/*
Copyright 2017 Vector Creations Ltd

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/minio/minio-go/v7"
	"github.com/rs/zerolog"
)

var maxPayloadSize = 1024 * 1024 * 105 // 105 MB

type submitServer struct {
	// External URI to /api
	apiPrefix string

	cfg      *config
	s3Client *minio.Client
	s3Bucket string

	issueRateLimiter   *rateLimiter
	storageRateLimiter *rateLimiter
}

// the type of payload which can be uploaded as JSON to the submit endpoint
type jsonPayload struct {
	Text      string            `json:"text"`
	AppName   string            `json:"app"`
	Version   string            `json:"version"`
	UserAgent string            `json:"user_agent"`
	Logs      []jsonLogEntry    `json:"logs"`
	Data      map[string]string `json:"data"`
	Labels    []string          `json:"labels"`
}

type jsonLogEntry struct {
	ID    string `json:"id"`
	Lines string `json:"lines"`
}

// the payload after parsing
type parsedPayload struct {
	UserText   string            `json:"user_text"`
	AppName    string            `json:"app_name"`
	Data       map[string]string `json:"data"`
	Labels     []string          `json:"labels"`
	Logs       []string          `json:"log_files"`
	LogErrors  []string          `json:"log_file_errors"`
	Files      []string          `json:"files"`
	FileErrors []string          `json:"file_errors"`

	MatrixWhoami *matrixWhoamiResponse `json:"-"`
	IMAWhoami    *imaWhoamiResponse    `json:"-"`

	IsInternal bool `json:"-"`

	VerifiedUserID   string `json:"verified_user_id"`
	VerifiedDeviceID string `json:"verified_device_id"`
}

func (p parsedPayload) WriteToBuffer(out *bytes.Buffer) {
	fmt.Fprintf(
		out,
		"%s\n\nNumber of logs: %d\nApplication: %s\n",
		p.UserText, len(p.Logs), p.AppName,
	)
	fmt.Fprintf(out, "Labels: %s\n", strings.Join(p.Labels, ", "))

	var dataKeys []string
	for k := range p.Data {
		dataKeys = append(dataKeys, k)
	}
	sort.Strings(dataKeys)
	for _, k := range dataKeys {
		v := p.Data[k]
		fmt.Fprintf(out, "%s: %s\n", k, v)
	}
	if len(p.LogErrors) > 0 {
		fmt.Fprint(out, "Log upload failures:\n")
		for _, e := range p.LogErrors {
			fmt.Fprintf(out, "    %s\n", e)
		}
	}
	if len(p.FileErrors) > 0 {
		fmt.Fprint(out, "Attachment upload failures:\n")
		for _, e := range p.FileErrors {
			fmt.Fprintf(out, "    %s\n", e)
		}
	}
}

type submitResponse struct {
	ReportURL   string `json:"report_url,omitempty"`
	IssueNumber string `json:"issue_number,omitempty"`
	IssueID     string `json:"issue_id,omitempty"`
}

var gplaySpamEmailRegex = regexp.MustCompile(`^[a-z]+.\d{5}@gmail\.com$`)

var iosDataFromAppPreferredKeys = []string{
	"User-Agent",
	"Version",
	"build",
	"contact_permission_granted",
	"device",
	"network_type",
	"os",
	"low_power_enabled",
	"user_id",
	"user_token",
	"utc_time",
	"local_time",
	"locale",
	"default_app_language",
	"verified_device_id",
	"source",
	"is_ios_on_mac",
	"is_issue_persistent",
	"media_included",
	"matrix_cross_signing",
	"matrix_device_id",
	"matrix_first_sync_done",
	"matrix_key_backup",
	"matrix_secret_storage",
	"matrix_secrets_master_key",
	"matrix_secrets_megolm_backup_key",
	"matrix_secrets_self_signing_key",
	"matrix_secrets_user_signing_key",
	"matrix_verified",
	"preferences",
	"labs",
	"feature_flags",
	"db_bridge_capabilities",
}

func (s *submitServer) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	log := zerolog.Ctx(req.Context()).With().Str("component", "submit_server").Logger()

	// if we attempt to return a response without reading the request body,
	// apache gets upset and returns a 500. Let's try this.
	defer req.Body.Close()
	defer io.Copy(io.Discard, req.Body)

	if req.Method != http.MethodPost && req.Method != http.MethodOptions {
		respond(405, w)
		return
	}

	// Set CORS
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Origin, X-Requested-With, Content-Type, Accept, Authorization")
	if req.Method == http.MethodOptions {
		respond(200, w)
		return
	}

	ip := clientIP(req)
	log = log.With().Str("client_ip", ip).Logger()
	if !s.storageRateLimiter.Allow(ip) {
		log.Warn().Msg("Client is over the storage rate limit, rejecting report")
		http.Error(w, "Too many reports", http.StatusTooManyRequests)
		return
	}

	// Generate S3 object prefix for this report
	t := time.Now().UTC()
	prefix := t.Format("2006-01-02/150405")
	randBytes := make([]byte, 5)
	rand.Read(randBytes)
	prefix += "-" + base32.StdEncoding.EncodeToString(randBytes)
	reportDir := prefix // S3 object prefix, not a local path
	listingURL := s.apiPrefix + "/listing/" + prefix
	log = log.With().
		Str("report_dir", reportDir).
		Str("listing_url", listingURL).
		Logger()
	ctx := log.WithContext(req.Context())

	log.Info().Msg("Handling report submission")

	p := s.parseRequest(ctx, w, req, reportDir)
	if p == nil {
		return
	}

	log.UpdateContext(func(c zerolog.Context) zerolog.Context {
		return c.Str("verified_user_id", p.VerifiedUserID).Str("verified_device_id", p.VerifiedDeviceID)
	})

	if req.Context().Err() != nil {
		return
	}

	issueKey := p.VerifiedUserID
	if issueKey == "" {
		issueKey = "ip:" + ip
	}
	err := s.saveReport(log, *p, reportDir, listingURL, issueKey)
	if err != nil {
		log.Err(err).Msg("Error handling report submission")
		http.Error(w, "Internal error", 500)
		return
	}
	log.Info().Msg("Successfully handled report submission")

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write([]byte("{}"))
}

// clientIP returns the address used for rate limiting. X-Real-IP is set by
// the ingress, unlike X-Forwarded-For which clients can prepend to. Tokens
// aren't used because random tokens would bypass the limit.
func clientIP(req *http.Request) string {
	if ip := strings.TrimSpace(req.Header.Get("X-Real-IP")); ip != "" {
		return ip
	}
	if host, _, err := net.SplitHostPort(req.RemoteAddr); err == nil {
		return host
	}
	return req.RemoteAddr
}

type globalBridgeStateInfo struct {
	IsHungry bool `json:"isHungry"`
}

type whoamiBridgeState struct {
	StateEvent string                `json:"stateEvent"`
	Info       globalBridgeStateInfo `json:"info"`
	Reason     string                `json:"reason"`
	Source     string                `json:"source"`
	CreatedAt  time.Time             `json:"createdAt"`
}

//type whoamiRemoteState struct {
//	StateEvent string         `json:"state_event"`
//	Info       map[string]any `json:"info"`
//	Reason     string         `json:"reason"`
//	Timestamp  int64          `json:"timestamp"`
//	RemoteID   string         `json:"remote_id"`
//	RemoteName string         `json:"remote_name"`
//}

type whoamiBridgeInfo struct {
	//Version     string                       `json:"version"`
	//ConfigHash  string                       `json:"configHash"`
	BridgeState whoamiBridgeState `json:"bridgeState"`
	//RemoteState map[string]whoamiRemoteState `json:"remoteState"`
}

type matrixWhoamiResponse struct {
	UserInfo struct {
		Token         string    `json:"token"`
		Username      string    `json:"username"`
		Hungryserv    bool      `json:"useHungryserv"`
		Channel       string    `json:"channel"`
		SupportRoomID string    `json:"supportRoomId"`
		Email         string    `json:"email"`
		CreatedAt     time.Time `json:"createdAt"`
		Subscription  struct {
			PlanID string `json:"planId"`
		} `json:"subscription"`
	}
	User struct {
		Bridges map[string]whoamiBridgeInfo `json:"bridges"`
	} `json:"user"`
	Matrix struct {
		UserID   string `json:"user_id"`
		DeviceID string `json:"device_id"`
	} `json:"matrix"`
}

type imaWhoamiResponse struct {
	IMAUserToken string `json:"ima_user_token"`
	AnalyticsID  string `json:"analytics_id"`
	Email        string `json:"email"`
	Subscription struct {
		ExpiresAt string `json:"expires_at"`
		Active    bool   `json:"active"`
	} `json:"subscription"`
}

func (s *submitServer) verifyIMAToken(ctx context.Context, auth, userID string) (*imaWhoamiResponse, error) {
	if len(auth) == 0 {
		return nil, fmt.Errorf("missing authorization header")
	} else if !strings.HasPrefix(auth, "Bearer ") {
		return nil, fmt.Errorf("invalid authorization header")
	}

	// The user ID in this case should be an email
	atIndex := strings.IndexRune(userID, '@')
	if atIndex <= 0 {
		return nil, fmt.Errorf("invalid user ID")
	}

	// All of iMessage on Android is on beeper.com
	apiServerURL, ok := s.cfg.APIServerURLs["beeper.com"]
	if !ok {
		return nil, fmt.Errorf("beeper.com server API server URL not configured")
	}

	baseURL, _ := url.Parse(apiServerURL)
	baseURL.Path = "/ima/whoami"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create http request: %w", err)
	}
	req.Header.Set("Authorization", auth)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to make whoami request: %w", err)
	}
	defer resp.Body.Close()
	var respData imaWhoamiResponse
	if respBytes, err := io.ReadAll(resp.Body); err != nil {
		return nil, fmt.Errorf("failed to read whoami response body (status %d): %w", resp.StatusCode, err)
	} else if resp.StatusCode != 200 {
		return nil, fmt.Errorf("whoami returned non-200 status code %d (data: %s)", resp.StatusCode, respBytes)
	} else if err = json.Unmarshal(respBytes, &respData); err != nil {
		return nil, fmt.Errorf("failed to parse success whoami response body: %w", err)
	}
	return &respData, nil
}

func (s *submitServer) verifyMatrixAccessToken(ctx context.Context, auth, userID string) (string, *matrixWhoamiResponse, error) {
	if len(auth) == 0 {
		return "", nil, fmt.Errorf("missing authorization header")
	} else if !strings.HasPrefix(auth, "Bearer ") {
		return "", nil, fmt.Errorf("invalid authorization header")
	}

	colonIndex := strings.IndexRune(userID, ':')
	if colonIndex <= 0 || strings.IndexRune(userID, '@') != 0 {
		return "", nil, fmt.Errorf("invalid user ID")
	}

	server := userID[colonIndex+1:]
	apiServerURL, ok := s.cfg.APIServerURLs[server]
	if !ok {
		return "", nil, fmt.Errorf("unsupported homeserver '%s'", server)
	}

	baseURL, _ := url.Parse(apiServerURL)
	baseURL.Path = "/whoami"
	baseURL.RawQuery = url.Values{"includeMatrix": []string{"1"}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL.String(), nil)
	if err != nil {
		return "", nil, fmt.Errorf("failed to create http request: %w", err)
	}
	req.Header.Set("Authorization", auth)
	var respData matrixWhoamiResponse
	resp, err := http.DefaultClient.Do(req)
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		return "", nil, fmt.Errorf("failed to make whoami request: %w", err)
	} else if respBytes, err := io.ReadAll(resp.Body); err != nil {
		return "", nil, fmt.Errorf("failed to read whoami response body (status %d): %w", resp.StatusCode, err)
	} else if resp.StatusCode != 200 {
		return "", nil, fmt.Errorf("whoami returned non-200 status code %d (data: %s)", resp.StatusCode, respBytes)
	} else if err = json.Unmarshal(respBytes, &respData); err != nil {
		return "", nil, fmt.Errorf("failed to parse success whoami response body: %w", err)
	}
	userID = respData.Matrix.UserID
	if userID == "" && respData.UserInfo.Username != "" {
		userID = fmt.Sprintf("@%s:%s", respData.UserInfo.Username, server)
	}
	return userID, &respData, nil
}

func isMultipart(contentType string) bool {
	if len(contentType) == 0 {
		return false
	}
	d, _, _ := mime.ParseMediaType(contentType)
	return d == "multipart/form-data"
}

// parseRequest attempts to parse a received request as a bug report. If
// the request cannot be parsed, it responds with an error and returns nil.
func (s *submitServer) parseRequest(ctx context.Context, w http.ResponseWriter, req *http.Request, reportDir string) *parsedPayload {
	log := zerolog.Ctx(ctx).With().Str("action", "parse_request").Logger()

	length, err := strconv.Atoi(req.Header.Get("Content-Length"))
	if err != nil {
		log.Err(err).Msg("Couldn't parse content-length")
		http.Error(w, "Bad content-length", http.StatusBadRequest)
		return nil
	}
	if length > maxPayloadSize {
		log.Error().Int("content_length", length).Msg("Content too large")
		http.Error(w, fmt.Sprintf("Content too large (max %d)", maxPayloadSize), http.StatusRequestEntityTooLarge)
		return nil
	}

	var p *parsedPayload
	if isMultipart(req.Header.Get("Content-Type")) {
		p, err = s.parseMultipartRequest(ctx, req, reportDir)
		if err != nil {
			log.Err(err).Msg("Error parsing multipart data")
			http.Error(w, "Bad multipart data", http.StatusBadRequest)
			return nil
		}
	} else {
		p, err = s.parseJSONRequest(ctx, req.Body, reportDir)
		if err != nil {
			log.Err(err).Msg("Error parsing JSON body")
			http.Error(w, fmt.Sprintf("Could not decode payload: %s", err.Error()), http.StatusBadRequest)
			return nil
		}
	}

	if strings.HasPrefix(strings.TrimSpace(p.UserText), "googleplaytester2") {
		log.Info().Msg("Dropping report with title googleplaytester2")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("{}"))
		return nil
	}
	// TODO remove this after the reports calm down
	if (p.Data["telephony_network_country_iso"] == "id" || p.Data["telephony_network_country_iso"] == "ke" || p.Data["telephony_network_country_iso"] == "my") && p.AppName == "bleeper" {
		log.Info().
			Str("user_text", p.UserText).
			Str("user_id", p.Data["user_id"]).
			Str("country_code", p.Data["telephony_network_country_iso"]).
			Msg("Dropping report from Indonesia, Kenya or Malaysia")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("{}"))
		return nil
	} else if p.Data["Version"] == "4.6.1 [140601]" && p.AppName == "bleeper" {
		log.Info().
			Str("user_text", p.UserText).
			Str("user_id", p.Data["user_id"]).
			Msg("Dropping report from Bleeper 4.6.1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("{}"))
		return nil
	}

	userID, hasUserID := p.Data["user_id"]
	delete(p.Data, "user_id")
	delete(p.Data, "verified_device_id")

	log = log.With().
		Str("user_id", userID).
		Bool("has_user_id", hasUserID).
		Logger()

	if !hasUserID {
		return p
	} else if p.AppName == "booper" {
		if gplaySpamEmailRegex.MatchString(userID) {
			log.Info().Str("user_id", userID).Msg("Droppnig report from Google Play test email")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("{}"))
			return nil
		}

		whoami, err := s.verifyIMAToken(req.Context(), req.Header.Get("Authorization"), userID)
		if err != nil {
			log.Warn().Err(err).Msg("Error verifying user ID")
			p.Data["unverified_user_id"] = userID
		} else {
			p.IMAWhoami = whoami
			p.VerifiedUserID = whoami.Email
			if p.VerifiedUserID != userID {
				log.Warn().
					Str("verified_user_id", p.VerifiedUserID).
					Msg("Mismatching user ID. Overriding with verified user ID")
			}
			p.Data["user_id"] = p.VerifiedUserID
		}
	} else {
		verifiedUserID, whoami, err := s.verifyMatrixAccessToken(req.Context(), req.Header.Get("Authorization"), userID)
		if err != nil {
			log.Warn().Err(err).Msg("Error verifying user ID")
			p.Data["unverified_user_id"] = userID
		} else {
			p.MatrixWhoami = whoami
			p.VerifiedUserID = verifiedUserID
			p.VerifiedDeviceID = whoami.Matrix.DeviceID
			if p.VerifiedUserID != userID {
				log.Warn().
					Str("verified_user_id", p.VerifiedUserID).
					Msg("Mismatching user ID. Overriding with verified user ID")
			}
			if p.VerifiedDeviceID != "" {
				p.Data["verified_device_id"] = p.VerifiedDeviceID
			}
			if p.VerifiedUserID != "" {
				p.Data["user_id"] = p.VerifiedUserID
			}
			if whoami.UserInfo.Token != "" {
				p.Data["user_token"] = whoami.UserInfo.Token
			}
		}
	}
	return p
}

func (s *submitServer) parseJSONRequest(ctx context.Context, body io.ReadCloser, reportDir string) (*parsedPayload, error) {
	log := zerolog.Ctx(ctx)

	var p jsonPayload
	if err := json.NewDecoder(body).Decode(&p); err != nil {
		return nil, err
	}

	parsed := parsedPayload{
		UserText: strings.TrimSpace(p.Text),
		Data:     make(map[string]string),
		Labels:   p.Labels,
	}

	if p.Data != nil {
		parsed.Data = p.Data
	}

	if len(p.Logs) > maxReportLogs {
		parsed.LogErrors = append(parsed.LogErrors, fmt.Sprintf("Skipped %d logs over the limit of %d", len(p.Logs)-maxReportLogs, maxReportLogs))
		p.Logs = p.Logs[:maxReportLogs]
	}
	for i, logfile := range p.Logs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		buf := bytes.NewBufferString(logfile.Lines)
		leafName, err := saveLogPartS3(ctx, s.s3Client, s.s3Bucket, i, logfile.ID, buf, reportDir)
		if err != nil {
			log.Err(err).Str("leaf_name", leafName).Msg("Error saving log")
			parsed.LogErrors = append(parsed.LogErrors, fmt.Sprintf("Error saving log %s: %v", leafName, err))
		} else {
			parsed.Logs = append(parsed.Logs, leafName)
		}
	}

	// backwards-compatibility hack: current versions of riot-android
	// don't set 'app', so we don't correctly file github issues.
	if p.AppName == "" && p.UserAgent == "Android" {
		parsed.AppName = "riot-android"

		// they also shove lots of stuff into 'Version' which we don't really
		// want in the github report
		for _, line := range strings.Split(p.Version, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			parts := strings.SplitN(line, ":", 2)
			key := strings.TrimSpace(parts[0])
			val := ""
			if len(parts) > 1 {
				val = strings.TrimSpace(parts[1])
			}
			parsed.Data[key] = val
		}
	} else {
		parsed.AppName = p.AppName

		if p.UserAgent != "" {
			parsed.Data["User-Agent"] = p.UserAgent
		}
		if p.Version != "" {
			parsed.Data["Version"] = p.Version
		}
	}

	return &parsed, nil
}

func (s *submitServer) parseMultipartRequest(ctx context.Context, req *http.Request, reportDir string) (*parsedPayload, error) {
	rdr, err := req.MultipartReader()
	if err != nil {
		return nil, err
	}

	p := parsedPayload{
		Data: make(map[string]string),
	}
	uploader := &partUploader{
		s3Client:     s.s3Client,
		bucket:       s.s3Bucket,
		reportDir:    reportDir,
		sem:          make(chan struct{}, maxConcurrentPartUploads),
		logBytesLeft: maxReportLogBytes,
	}

	for parts := 0; ; parts++ {
		part, err := rdr.NextPart()
		if err == io.EOF {
			break
		} else if err == nil && parts >= maxReportParts {
			err = fmt.Errorf("too many parts (max %d)", maxReportParts)
		}
		if err != nil {
			uploader.wg.Wait()
			return nil, err
		}

		if err = s.parseFormPart(ctx, part, &p, uploader); err != nil {
			uploader.wg.Wait()
			return nil, err
		}
	}
	uploader.finish(&p)
	return &p, nil
}

const (
	maxConcurrentPartUploads = 8
	maxReportParts           = 1000
	maxReportLogs            = 100
	maxReportFiles           = 100
	maxReportLogBytes        = 512 * 1024 * 1024
)

type partUpload struct {
	isLog    bool
	partName string
	leafName string
	err      error
}

type partUploader struct {
	s3Client  *minio.Client
	bucket    string
	reportDir string
	sem       chan struct{}
	wg        sync.WaitGroup
	uploads   []*partUpload
	logCount  int

	logBytesLeft int64
}

func (u *partUploader) start(ctx context.Context, upload *partUpload, data []byte, compressed bool) {
	u.uploads = append(u.uploads, upload)
	if upload.isLog {
		u.logCount++
	}
	u.sem <- struct{}{}
	u.wg.Add(1)
	go func() {
		defer func() {
			<-u.sem
			u.wg.Done()
		}()
		upload.err = putS3Object(ctx, u.s3Client, u.bucket, u.reportDir, upload.leafName, data, compressed)
		if upload.err != nil {
			zerolog.Ctx(ctx).Err(upload.err).Str("part_name", upload.partName).Msg("Error saving part")
		}
	}()
}

func (u *partUploader) finish(p *parsedPayload) {
	u.wg.Wait()
	for _, upload := range u.uploads {
		switch {
		case upload.isLog && upload.err != nil:
			p.LogErrors = append(p.LogErrors, fmt.Sprintf("Error saving %s: %v", upload.partName, upload.err))
		case upload.isLog:
			p.Logs = append(p.Logs, upload.leafName)
		case upload.err != nil:
			p.FileErrors = append(p.FileErrors, fmt.Sprintf("Error saving %s: %v", upload.partName, upload.err))
		default:
			p.Files = append(p.Files, upload.leafName)
		}
	}
}

func (s *submitServer) parseFormPart(ctx context.Context, part *multipart.Part, p *parsedPayload, uploader *partUploader) error {
	defer part.Close()
	field := part.FormName()
	partName := part.FileName()
	log := zerolog.Ctx(ctx).With().
		Str("field", field).
		Str("part_name", partName).
		Logger()

	if (field == "log" || field == "compressed-log") && uploader.logCount >= maxReportLogs {
		p.LogErrors = append(p.LogErrors, fmt.Sprintf("Error saving %s: too many logs", partName))
		return nil
	} else if field == "file" && len(uploader.uploads)-uploader.logCount >= maxReportFiles {
		p.FileErrors = append(p.FileErrors, fmt.Sprintf("Error saving %s: too many files", partName))
		return nil
	}

	var partReader io.Reader
	if field == "compressed-log" {
		// decompress logs as we read them.
		//
		// we could save the log directly rather than unzipping and re-zipping,
		// but doing so conveys the benefit of checking the validity of the
		// gzip at upload time.
		zrdr, err := gzip.NewReader(part)
		if err != nil {
			// we don't reject the whole request if there is an
			// error reading one attachment.
			log.Err(err).Msg("Error unzipping part")

			p.LogErrors = append(p.LogErrors, fmt.Sprintf("Error unzipping %s: %v", partName, err))
			return nil
		}
		defer zrdr.Close()
		partReader = zrdr
	} else {
		// read the field data directly from the multipart part
		partReader = part
	}

	if field == "file" {
		if !filenameRegexp.MatchString(partName) {
			log.Error().Msg("Error saving file part: invalid upload filename")
			p.FileErrors = append(p.FileErrors, fmt.Sprintf("Error saving %s: invalid upload filename", partName))
			return nil
		}
		data, err := io.ReadAll(partReader)
		if err != nil {
			return err
		}
		uploader.start(ctx, &partUpload{partName: partName, leafName: partName}, data, false)
		return nil
	}

	if field == "log" || field == "compressed-log" {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		n, err := io.Copy(gz, io.LimitReader(partReader, uploader.logBytesLeft+1))
		uploader.logBytesLeft -= n
		if err == nil && uploader.logBytesLeft < 0 {
			err = fmt.Errorf("logs exceed %d bytes", maxReportLogBytes)
		}
		if err == nil {
			err = gz.Close()
		}
		if err != nil {
			log.Err(err).Msg("Error saving (compressed-)log")
			p.LogErrors = append(p.LogErrors, fmt.Sprintf("Error saving %s: %v", partName, err))
			return nil
		}
		leafName := logLeafName(uploader.logCount, partName)
		uploader.start(ctx, &partUpload{isLog: true, partName: partName, leafName: leafName}, buf.Bytes(), true)
		return nil
	}

	b, err := io.ReadAll(partReader)
	if err != nil {
		return err
	}
	data := string(b)
	formPartToPayload(field, data, p)
	return nil
}

// formPartToPayload updates the relevant part of *p from a name/value pair
// read from the form data.
func formPartToPayload(field, data string, p *parsedPayload) {
	switch field {
	case "text":
		p.UserText = data
	case "app":
		p.AppName = data
	case "version":
		p.Data["Version"] = data
	case "user_agent":
		p.Data["User-Agent"] = data
	case "label":
		p.Labels = append(p.Labels, data)
		if len(p.Data[field]) == 0 {
			p.Data[field] = data
		} else {
			p.Data[field] = fmt.Sprintf("%s, %s", p.Data[field], data)
		}
	default:
		p.Data[field] = data
	}
}

// we use a quite restrictive regexp for the filenames; in particular:
//
//   - a limited set of extensions. We are careful to limit the content-types
//     we will serve the files with, but somebody might accidentally point an
//     Apache or nginx at the upload directory, which would serve js files as
//     application/javascript and open XSS vulnerabilities.
//
// * no silly characters (/, ctrl chars, etc)
//
// * nothing starting with '.'
var filenameRegexp = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}\.(?i:jpg|jpeg|png|webp|heic|gif|mp4|txt|mov|heif|har|json)$`)

// we require a sensible extension, and don't allow the filename to start with
// '.'
var logRegexp = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,127}\.(log|txt)$`)

func (s *submitServer) saveReportBackground(ctx context.Context, p parsedPayload, listingURL string) error {
	var resp submitResponse

	if err := s.submitLinearIssue(ctx, p, listingURL, &resp); err != nil {
		return err
	}

	if err := s.submitWebhook(ctx, p, listingURL, &resp); err != nil {
		return err
	}

	return nil
}

func (s *submitServer) saveReport(log zerolog.Logger, p parsedPayload, reportDir, listingURL, issueKey string) error {
	rateLimited := !s.issueRateLimiter.Allow(issueKey)
	if rateLimited {
		p.Data["issue_rate_limited"] = "true"
	}

	var summaryBuf bytes.Buffer
	p.WriteToBuffer(&summaryBuf)
	ctx := log.WithContext(context.Background())
	if err := uploadToS3(ctx, s.s3Client, s.s3Bucket, reportDir, "details.log", &summaryBuf, true); err != nil {
		log.Err(err).Msg("Error uploading report details")
		return err
	}

	if rateLimited {
		log.Warn().Msg("User is over the issue rate limit, stored report without creating an issue")
		return nil
	}

	go func() {
		err := s.saveReportBackground(ctx, p, listingURL)
		if err != nil {
			log.Err(err).Msg("Error submitting report in background")
		}
	}()

	return nil
}

func (s *submitServer) submitLinearIssue(ctx context.Context, p parsedPayload, listingURL string, resp *submitResponse) error {
	log := zerolog.Ctx(ctx).With().
		Str("action", "submit_linear_issue").
		Logger()

	// Get the appropriate Linear token - check override first, then fall back to default
	linearToken := s.cfg.LinearToken
	if p.VerifiedUserID != "" {
		if overrideToken, ok := s.cfg.LinearTokenOverride[p.VerifiedUserID]; ok {
			linearToken = overrideToken
		}
	}

	if len(linearToken) == 0 {
		return nil
	}

	teamID, ok := appToTeamID[p.AppName]
	if !ok {
		return nil
	}

	bridge := p.Data["bridge"]

	labelIDs := []string{labelRageshake}
	subscriberIDs := make([]string, 0)

	// Determine if the user has a Linear ID and add them to the subscriber
	// list if they do have an ID.
	var email string
	if p.MatrixWhoami != nil && p.MatrixWhoami.UserInfo.Email != "" {
		email = p.MatrixWhoami.UserInfo.Email
	} else if p.IMAWhoami != nil && p.IMAWhoami.Email != "" {
		email = p.IMAWhoami.Email
	}
	if email != "" {
		if linearID := getLinearID(ctx, email, linearToken); linearID != "" {
			subscriberIDs = []string{linearID}
		}
	}

	if p.AppName == "booper" {
		labelIDs = append(labelIDs, labelBooperApp)
	}

	isInternal := len(subscriberIDs) > 0 || strings.HasSuffix(p.VerifiedUserID, ":beeper-dev.com") || strings.HasSuffix(p.VerifiedUserID, ":beeper-staging.com")
	if isInternal {
		p.IsInternal = true
		labelIDs = append(labelIDs, labelInternalUser)
	} else {
		labelIDs = append(labelIDs, labelSupportReview)
		if p.MatrixWhoami != nil {
			if p.MatrixWhoami.UserInfo.Channel == "NIGHTLY" {
				labelIDs = append(labelIDs, labelNightlyUser)
			}
			switch p.MatrixWhoami.UserInfo.Subscription.PlanID {
			case "PLUS":
				labelIDs = append(labelIDs, labelPlusUser)
			case "PLUS_PLUS":
				labelIDs = append(labelIDs, labelPlusPlusUser)
			}
		}
	}
	if p.MatrixWhoami != nil {
		if !isInternal && p.MatrixWhoami.UserInfo.CreatedAt.Add(24*time.Hour).After(time.Now()) {
			labelIDs = append(labelIDs, labelNewUser)
		}
	}

	if bridge != "" && bridge != "all" && bridge != "matrix" && bridge != "beeper" {
		if bridge == "android-sms" || bridge == "androidsms" {
			teamID = linearTeamAndroid
		} else {
			teamID = linearTeamBackend
		}
		if bridgeLabelID, ok := bridgeToLabelID[bridge]; ok {
			labelIDs = append(labelIDs, bridgeLabelID)
		}
	}
	if problem, ok := p.Data["problem"]; ok {
		if problem == problemBridgeRequest || problem == problemFeatureRequest || problem == problemSuggestion {
			teamID = linearTeamProduct
		}
		if problemLabelID, ok := problemToLabelID[problem]; ok {
			labelIDs = append(labelIDs, problemLabelID)
		}
	}
	if userPriority, ok := p.Data["user_priority"]; ok {
		if userPriorityLabelID, ok := userPriorityToLabelID[strings.ToLower(userPriority)]; ok {
			labelIDs = append(labelIDs, userPriorityLabelID)
		}
	}

	title, body := s.buildGenericIssueRequest(ctx, p, listingURL)

	log.Info().
		Str("team_id", teamID).
		Strs("label_ids", labelIDs).
		Strs("subscriber_ids", subscriberIDs).
		Str("title", title).
		Msg("Creating issue")

	var err error
	backoff := 1
	for backoff <= 32 {
		var createResp CreateIssueResponse
		err := LinearRequest(ctx, &GraphQLRequest{
			Token: linearToken,
			Query: mutationCreateIssue,
			Variables: map[string]interface{}{
				"input": map[string]interface{}{
					"teamId":        teamID,
					"title":         title,
					"description":   body,
					"labelIds":      labelIDs,
					"subscriberIds": subscriberIDs,
				},
			},
		}, &createResp)
		if err == nil {
			// Success, log info about the issue and return

			resp.ReportURL = createResp.IssueCreate.Issue.URL
			resp.IssueNumber = createResp.IssueCreate.Issue.Identifier
			resp.IssueID = createResp.IssueCreate.Issue.ID

			log.Info().
				Str("url", createResp.IssueCreate.Issue.URL).
				Any("issue_create_resp", createResp.IssueCreate).
				Any("rageshake_response", resp).
				Msg("Created issue")

			return nil
		} else {
			log.Err(err).Msg("Error creating issue in Linear")
			time.Sleep(time.Duration(backoff) * time.Second)
			backoff *= 2
		}
	}
	return err
}

type webhookRequest struct {
	Payload     parsedPayload `json:"payload"`
	ListingURL  string        `json:"listing_url"`
	ReportURL   string        `json:"report_url"`
	IssueNumber string        `json:"issue_number"`
	IssueID     string        `json:"issue_id"`
}

func (s *submitServer) submitWebhook(ctx context.Context, p parsedPayload, listingURL string, submitResp *submitResponse) error {
	log := zerolog.Ctx(ctx).With().Str("action", "submit_webhook").Logger()
	if len(s.cfg.WebhookURL) == 0 {
		return nil
	}

	reqData := &webhookRequest{
		Payload:     p,
		ListingURL:  listingURL,
		ReportURL:   submitResp.ReportURL,
		IssueNumber: submitResp.IssueNumber,
		IssueID:     submitResp.IssueID,
	}

	var body bytes.Buffer
	var req *http.Request
	var resp *http.Response
	var err error
	defer func() {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
	}()

	if err = json.NewEncoder(&body).Encode(reqData); err != nil {
		return fmt.Errorf("failed to encode JSON for webhook: %w", err)
	} else if req, err = http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.WebhookURL, &body); err != nil {
		return fmt.Errorf("failed to prepare webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	backoff := 1
	for backoff <= 32 {
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			log.Err(err).Msg("Error sending webhook request")
		} else if resp.StatusCode < 200 || resp.StatusCode > 300 {
			log.Warn().Int("status_code", resp.StatusCode).Msg("Unexpected webhook response status")
		} else {
			return nil
		}
		time.Sleep(time.Duration(backoff) * time.Second)
		backoff *= 2
	}
	return err
}

var userIDRegexp = regexp.MustCompile(`^@([^:]+):(beeper\.com|beeper-staging\.com|beeper-dev\.com)$`)

func getUsernameFromPayload(p parsedPayload) (string, string, bool) {
	isVerified := false
	userID := p.Data["user_id"]
	adminLink := ""
	if len(userID) == 0 {
		userID = p.Data["unverified_user_id"]
		if len(userID) == 0 {
			userID = "unknown user"
		} else {
			userID = fmt.Sprintf("[unverified] %s", userID)
		}
	} else {
		isVerified = true
		adminLink = fmt.Sprintf("https://admin.beeper.com/user/%s", strings.TrimPrefix(userID, "@"))
		if match := userIDRegexp.FindStringSubmatch(userID); match != nil {
			username := match[1]
			domain := match[2]
			adminLink = fmt.Sprintf("https://admin.%s/user/%s", domain, username)
		}
	}
	// Note: for staging/dev we still return the entire userID so it's clear they're not prod
	return strings.TrimPrefix(strings.TrimSuffix(userID, ":beeper.com"), "@"), adminLink, isVerified
}

func buildReportTitle(userID string, p parsedPayload) string {
	// set the title to the first (non-empty) line of the user's report, if any
	trimmedUserText := strings.TrimSpace(p.UserText)
	if trimmedUserText == "" {
		trimmedUserText = "Untitled report"
	} else if i := strings.IndexAny(trimmedUserText, "\r\n"); i >= 0 {
		trimmedUserText = trimmedUserText[0:i]
	}
	title := fmt.Sprintf("%s: %s", userID, trimmedUserText)
	if len(title) > 200 {
		title = title[:200]
	}
	return title
}

func (s *submitServer) createToken(path string) (string, error) {
	claims := &jwt.RegisteredClaims{
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
		Issuer:    rageshakeIssuer,
		Subject:   path,
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(s.cfg.BugsJWTSecret))
}

func (s *submitServer) buildReportBody(ctx context.Context, p parsedPayload, listingURL string) *bytes.Buffer {
	var bodyBuf bytes.Buffer

	textLines := strings.Split(p.UserText, "\n")
	for i, line := range textLines {
		textLines[i] = fmt.Sprintf("> %s", html.EscapeString(line))
	}
	userText := strings.Join(textLines, "\n")

	if len(p.Data["user_id"]) == 0 && len(p.Data["unverified_user_id"]) > 0 {
		fmt.Fprintf(&bodyBuf, "Rageshake server was unable to verify the access token used to send this report. It is possible the user's session is corrupted, or that rageshake failed to talk to api server. The support room notice was not sent.\n\n")
	}

	if p.AppName == "beeper-desktop" && !strings.Contains(p.Data["User-Agent"], "Electron") && !p.IsInternal {
		fmt.Fprintf(&bodyBuf, "## User may be using unsupported environment like chat.beeper.com\n\n`User-Agent` field doesn't contain \"Electron\".\n\n")
	}

	fmt.Fprintf(&bodyBuf, "### User message:\n\n%s\n\n", userText)

	for _, file := range p.Files {
		imageifier := ""
		fileURL := listingURL + "/" + file
		ext := strings.ToLower(filepath.Ext(file))
		if ext == ".jpg" || ext == ".jpeg" || ext == ".png" || ext == ".gif" || ext == ".webp" {
			jwtTok, err := s.createToken(strings.TrimPrefix(fileURL, s.apiPrefix+"/listing/"))
			if err != nil {
				zerolog.Ctx(ctx).Err(err).Msg("Error creating token for image URL")
			} else {
				imageifier = "!"
				fileURL = fileURL + "?tok=" + jwtTok
			}
		}
		fmt.Fprintf(
			&bodyBuf,
			"%s[%s](%s)\n",
			imageifier,
			file,
			fileURL,
		)
	}

	var dataKeys, eventDataKeys []string
	var eventSource string
	var messageSendStatusInfo string
	var disappearingMessageInfo string
	var replyPathPattern string
	var cvCollectionViewHierarchy string
	var roomDescription string
	var attachmentDescription string
	var latestReadReceipt string
	var roomFeatures string
	var localBridgeState string
	for k := range p.Data {
		switch k {
		case "event_id", "room_id", "event_timestamp":
			eventDataKeys = append(eventDataKeys, k)
		case "decrypted_event_source":
			eventSource = p.Data[k]
		case "disappearing_message_info":
			disappearingMessageInfo = p.Data[k]
		case "message_send_status_info":
			messageSendStatusInfo = p.Data[k]
		case "reply_path_pattern":
			replyPathPattern = p.Data[k]
		case "cv_collection_view_hierarchy":
			cvCollectionViewHierarchy = p.Data[k]
		case "room_description":
			roomDescription = p.Data[k]
		case "attachment_description":
			attachmentDescription = p.Data[k]
		case "latest_read_receipt":
			latestReadReceipt = p.Data[k]
		case "room_features":
			roomFeatures = p.Data[k]
		case "local_bridge_state":
			localBridgeState = p.Data[k]
		default:
			dataKeys = append(dataKeys, k)
		}
	}
	dataKeys = orderDataFromAppKeys(p.AppName, dataKeys)
	sort.Strings(eventDataKeys)

	printDataKeys(p, &bodyBuf, "Event data", eventDataKeys)
	if eventSource != "" {
		_, _ = fmt.Fprintf(&bodyBuf, "### Event source:\n\n```json\n%s\n```\n", eventSource)
	}
	if disappearingMessageInfo != "" {
		_, _ = fmt.Fprintf(&bodyBuf, "### Disappearing message info:\n\n```json\n%s\n```\n", disappearingMessageInfo)
	}
	if messageSendStatusInfo != "" {
		_, _ = fmt.Fprintf(&bodyBuf, "### Message send status info:\n\n```json\n%s\n```\n", messageSendStatusInfo)
	}
	if replyPathPattern != "" {
		_, _ = fmt.Fprintf(&bodyBuf, "### Reply Path Pattern:\n\n```json\n%s\n```\n", replyPathPattern)
	}
	if cvCollectionViewHierarchy != "" {
		_, _ = fmt.Fprintf(&bodyBuf, "### Conversation View Hierarchy:\n\n```json\n%s\n```\n", cvCollectionViewHierarchy)
	}
	if roomDescription != "" {
		_, _ = fmt.Fprintf(&bodyBuf, "### Room description:\n\n```json\n%s\n```\n", roomDescription)
	}
	if roomFeatures != "" {
		_, _ = fmt.Fprintf(&bodyBuf, "### Room features:\n\n```json\n%s\n```\n", roomFeatures)
	}
	if attachmentDescription != "" {
		_, _ = fmt.Fprintf(&bodyBuf, "### Attachment description:\n\n```json\n%s\n```\n", attachmentDescription)
	}
	if latestReadReceipt != "" {
		_, _ = fmt.Fprintf(&bodyBuf, "### Latest read receipt:\n\n```json\n%s\n```\n", latestReadReceipt)
	}
	if localBridgeState != "" {
		_, _ = fmt.Fprintf(&bodyBuf, "### Local Bridge State:\n\n```json\n%s\n```\n", localBridgeState)
	}
	printDataKeys(p, &bodyBuf, "Data from app", dataKeys)

	return &bodyBuf
}

func printDataKeys(p parsedPayload, output io.Writer, title string, keys []string) {
	if len(keys) == 0 {
		return
	}
	fmt.Fprintf(output, "### %s:\n\n```yaml\n", title)

	for _, k := range keys {
		v := p.Data[k]
		fmt.Fprintf(output, "%s: %s\n", k, v)
	}

	fmt.Fprintf(output, "```\n")
}

func orderDataFromAppKeys(appName string, keys []string) []string {
	if !isIOSBugReportApp(appName) {
		sort.Strings(keys)
		return keys
	}

	remaining := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		remaining[key] = struct{}{}
	}

	ordered := make([]string, 0, len(keys))
	for _, key := range iosDataFromAppPreferredKeys {
		if _, ok := remaining[key]; !ok {
			continue
		}
		ordered = append(ordered, key)
		delete(remaining, key)
	}

	tail := make([]string, 0, len(remaining))
	for key := range remaining {
		tail = append(tail, key)
	}
	sort.Strings(tail)

	return append(ordered, tail...)
}

func isIOSBugReportApp(appName string) bool {
	normalized := strings.ToLower(strings.TrimSpace(appName))
	return strings.HasSuffix(normalized, "-ios")
}

func (s *submitServer) buildGenericIssueRequest(ctx context.Context, p parsedPayload, listingURL string) (title, body string) {
	bodyBuf := s.buildReportBody(ctx, p, listingURL)

	username, adminLink, isVerified := getUsernameFromPayload(p)

	// Swap out rageshake API url for SSO-version
	rageshakeLogsURL := strings.ReplaceAll(listingURL, "rageshake.", "rageshake-sso.")

	// Add log links to the body
	fmt.Fprintf(bodyBuf, "\n### [Rageshake Logs](%s)", rageshakeLogsURL)
	if isVerified {
		fmt.Fprintf(bodyBuf, " | [User Admin](%s)", adminLink)
		if bridgeLogsURL, megahungryLogsURL, err := makeGrafanaLogsURLs(username); err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Error generating grafana URL")
		} else {
			fmt.Fprintf(bodyBuf, " | [Bridge Logs](%s)", bridgeLogsURL)
			fmt.Fprintf(bodyBuf, " | [Megahungry Logs](%s)", megahungryLogsURL)
		}
	}

	title = buildReportTitle(username, p)

	body = bodyBuf.String()

	return
}

func respond(code int, w http.ResponseWriter) {
	w.WriteHeader(code)
	w.Write([]byte("{}"))
}

// S3 helpers
func logLeafName(logNum int, filename string) string {
	if logRegexp.MatchString(filename) {
		return filename
	}
	return fmt.Sprintf("logs-%04d.log", logNum)
}

func saveLogPartS3(ctx context.Context, s3Client *minio.Client, bucket string, logNum int, filename string, reader io.Reader, reportDir string) (string, error) {
	leafName := logLeafName(logNum, filename)

	err := uploadToS3(ctx, s3Client, bucket, reportDir, leafName, reader, true)
	if err != nil {
		return "", err
	}
	return leafName, nil
}

func putS3Object(ctx context.Context, s3Client *minio.Client, bucket, prefix, name string, data []byte, gzipped bool) error {
	objectName := prefix + "/" + name
	if gzipped {
		objectName += ".gz"
	}
	_, err := s3Client.PutObject(ctx, bucket, objectName, bytes.NewReader(data), int64(len(data)), minio.PutObjectOptions{})
	if err != nil {
		return fmt.Errorf("failed to upload to S3: %w", err)
	}
	zerolog.Ctx(ctx).Debug().
		Str("action", "upload_to_s3").
		Str("object_name", objectName).
		Int("size", len(data)).
		Msg("Successfully uploaded to S3")
	return nil
}

func uploadToS3(ctx context.Context, s3Client *minio.Client, bucket, prefix, name string, reader io.Reader, compress bool) error {
	log := zerolog.Ctx(ctx).With().
		Str("action", "upload_to_s3").
		Str("bucket", bucket).
		Str("prefix", prefix).
		Str("name", name).
		Bool("compress", compress).
		Logger()
	objectName := prefix + "/" + name
	r := reader // make a copy of reader so that the goroutine can copy from the original
	if compress {
		log.Trace().Str("object_name", objectName).Msg("Compressing data before upload")
		pr, pw := io.Pipe()
		defer pr.Close()
		go func() {
			gz := gzip.NewWriter(pw)
			_, err := io.Copy(gz, reader)
			gz.Close()
			pw.CloseWithError(err)
		}()
		r = pr
		objectName += ".gz"
	}
	log.Trace().Str("object_name", objectName).Msg("Uploading object to S3")
	_, err := s3Client.PutObject(ctx, bucket, objectName, r, -1, minio.PutObjectOptions{
		PartSize: 5 * 1024 * 1024, // 5MB part size so that our memory usage doesn't balloon
	})
	if err != nil {
		return fmt.Errorf("failed to upload to S3: %w", err)
	}
	log.Debug().Str("object_name", objectName).Msg("Successfully uploaded to S3")
	return nil
}
