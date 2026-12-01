// Package install sets sbc up from a subscription link.
package install

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
	"github.com/xiaosq2000/sing-box-manager/internal/paths"
	"github.com/xiaosq2000/sing-box-manager/internal/singbox"
	"github.com/xiaosq2000/sing-box-manager/internal/trust"
)

// DefaultListenPort is where the local proxy listens unless it is taken.
const DefaultListenPort = 1080

var linkPath = regexp.MustCompile(`^/sub/([A-Za-z0-9_-]{22})/?$`)

// Link is a parsed subscription link. Its token is a credential, so errors
// name it only as [token].
type Link struct {
	base  string
	token string
}

func isAllowedLinkURL(u *url.URL) bool {
	if u == nil || u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ParseLink accepts https://host/sub/<token> (or http:// on loopback for local
// fixtures), with or without a trailing slash.
func ParseLink(text string) (Link, error) {
	text = strings.TrimPrefix(strings.TrimSpace(text), "\ufeff")
	parsed, err := url.Parse(strings.TrimSpace(text))
	if err != nil || !isAllowedLinkURL(parsed) || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return Link{}, i18n.New("that is not a subscription link")
	}
	match := linkPath.FindStringSubmatch(parsed.Path)
	if match == nil {
		return Link{}, i18n.New("that is not a subscription link")
	}
	return Link{base: parsed.Scheme + "://" + parsed.Host + "/sub/" + match[1], token: match[1]}, nil
}

// String returns the link, which is a credential.
func (l Link) String() string { return l.base }

// Masked returns the link with most of its token hidden, for display.
func (l Link) Masked() string {
	return strings.TrimSuffix(l.base, l.token) + l.token[:4] + "…" + l.token[len(l.token)-4:]
}

func (l Link) redact(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(strings.ReplaceAll(err.Error(), l.token, "[token]"))
}

// ProxyUsername is the username the local proxy asks for when it asks for one.
const ProxyUsername = "sbc"

// Auth says whether the local proxy asks for a username and password.
type Auth int

const (
	// AuthAuto keeps an earlier install's choice, and otherwise asks for a
	// password only where other people use the machine.
	AuthAuto Auth = iota
	AuthOn
	AuthOff
)

// Installer holds what an install needs, so tests can point it elsewhere.
type Installer struct {
	Client *http.Client
	Keys   []string
	Layout paths.Layout
	OS     string
	Arch   string
	Log    io.Writer
	Auth   Auth
	// Shared reports whether other people use this machine. Nil means
	// SharedHost.
	Shared func() bool
}

// Result describes a finished install.
type Result struct {
	SingBox    string
	SBC        string
	ListenPort int
	// Auth says whether the proxy asks for a password.
	Auth bool
	// Envelope is the subscription the install came from.
	Envelope *Envelope
}

// Envelope is the part of the sbc subscription envelope that sbc reads.
type Envelope struct {
	Version     int             `json:"version"`
	Config      json.RawMessage `json:"config"`
	ConfigTun   json.RawMessage `json:"config_tun"`
	DefaultNode string          `json:"default_node"`
	Nodes       []Node          `json:"nodes"`
}

// Node is one server in the subscription.
type Node struct {
	Name      string   `json:"name"`
	Protocols []string `json:"protocols"`
}

// RefreshResult reports what a refresh fetched. Envelope is nil when the
// portal answered 304.
type RefreshResult struct {
	ConfigChanged bool
	Envelope      *Envelope
}

func clearUninstallSentinels(layout paths.Layout) error {
	for _, dir := range []string{layout.Config, layout.Data} {
		if dir == "" {
			continue
		}
		matches, err := filepath.Glob(filepath.Join(dir, ".sbc-uninstall-*"))
		if err != nil {
			return err
		}
		for _, match := range matches {
			if err := os.Remove(match); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

// Install downloads what the link's release lists, checks each file against
// the signed manifest in a temporary staging directory, and publishes the
// checked files atomically so a failed reinstall never damages live files.
func (i *Installer) Install(link Link) (*Result, error) {
	if err := clearUninstallSentinels(i.Layout); err != nil {
		return nil, err
	}
	manifest, err := i.manifest(link)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(i.Layout.Data, 0o700); err != nil {
		return nil, err
	}
	stage, err := os.MkdirTemp(i.Layout.Data, ".install-")
	if err != nil {
		return nil, err
	}
	staged := *i
	staged.Layout = paths.Layout{
		Config: filepath.Join(stage, "config"),
		Data:   filepath.Join(stage, "data"),
		Exe:    i.Layout.Exe,
	}
	cand := &Candidate{Layout: staged.Layout, stage: stage, files: map[string]string{}}
	defer cand.Close()

	platform := i.OS + "-" + i.Arch
	if err := staged.installSingBox(link, manifest, platform); err != nil {
		return nil, err
	}
	if err := staged.installRules(link, manifest); err != nil {
		return nil, err
	}
	envelope, usage, err := i.fetchConfig(link, manifest.SingBox)
	if err != nil {
		return nil, err
	}
	config := envelope.Config
	local, err := i.local()
	if err != nil {
		return nil, err
	}
	patched, err := singbox.Patch(config, local)
	if err != nil {
		return nil, err
	}
	if err := paths.WriteFile(staged.Layout.ConfigFile(), patched, 0o600); err != nil {
		return nil, err
	}
	if err := singbox.Check(staged.Layout.SingBox(), staged.Layout.Data, staged.Layout.ConfigFile()); err != nil {
		return nil, err
	}
	if err := paths.WriteFile(staged.Layout.SingBoxVersion(), []byte(manifest.SingBox+"\n"), 0o644); err != nil {
		return nil, err
	}
	if err := paths.WriteFile(staged.Layout.Link(), []byte(link.String()+"\n"), 0o600); err != nil {
		return nil, err
	}
	cand.files[i.Layout.ConfigFile()] = staged.Layout.ConfigFile()
	cand.files[i.Layout.SingBoxVersion()] = staged.Layout.SingBoxVersion()
	cand.files[i.Layout.Link()] = staged.Layout.Link()
	if err := stageSyncedHysteria2Override(i.Layout, staged.Layout, config, cand); err != nil {
		return nil, err
	}
	for _, pair := range [][2]string{
		{staged.Layout.Bin(), i.Layout.Bin()},
		{filepath.Join(staged.Layout.Data, "rules"), filepath.Join(i.Layout.Data, "rules")},
	} {
		if err = filepath.WalkDir(pair[0], func(p string, entry os.DirEntry, walkErr error) error {
			if os.IsNotExist(walkErr) {
				return nil
			}
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				return nil
			}
			rel, relErr := filepath.Rel(pair[0], p)
			if relErr == nil {
				cand.files[filepath.Join(pair[1], rel)] = p
			}
			return relErr
		}); err != nil {
			return nil, err
		}
	}
	if err := cand.Apply(i.Layout, nil, nil); err != nil {
		return nil, err
	}
	i.saveUsage(usage)
	return &Result{SingBox: manifest.SingBox, SBC: manifest.SBC, ListenPort: local.ListenPort, Auth: local.Username != "", Envelope: envelope}, nil
}

// local picks this machine's settings. A reinstall keeps the port and the
// password, which the running sing-box and open shells still use.
func (i *Installer) local() (singbox.Local, error) {
	var local singbox.Local
	reinstall := false
	if config, err := os.ReadFile(i.Layout.ConfigFile()); err == nil {
		if earlier, err := singbox.ReadLocal(config); err == nil && earlier.ListenPort > 0 {
			local.ListenPort, local.Username, local.Password = earlier.ListenPort, earlier.Username, earlier.Password
			reinstall = true
		}
	}
	var err error
	if local.ListenPort == 0 {
		if local.ListenPort, err = singbox.FreePort(DefaultListenPort); err != nil {
			return local, err
		}
	}
	if local.APIPort, err = singbox.FreePort(0); err != nil {
		return local, err
	}
	if local.APISecret, err = randomHex(16); err != nil {
		return local, err
	}
	switch {
	case i.Auth == AuthOff:
		local.Username, local.Password = "", ""
	case local.Username != "":
	case i.Auth == AuthOn || (!reinstall && i.shared()):
		local.Username = ProxyUsername
		if local.Password, err = randomHex(16); err != nil {
			return local, err
		}
	}
	if bw, ok, err := singbox.LoadHysteria2Bandwidth(i.Layout.Hysteria2File()); err != nil {
		return local, err
	} else if ok {
		local.Hysteria2 = bw
	}
	return local, nil
}

func (i *Installer) shared() bool {
	if i.Shared != nil {
		return i.Shared()
	}
	return SharedHost(i.OS)
}

func randomHex(size int) (string, error) {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return hex.EncodeToString(data), nil
}

func (i *Installer) get(link Link, rawURL string) ([]byte, error) {
	body, _, err := i.fetch(link, rawURL)
	return body, err
}

// fetch is get with the response's headers.
func (i *Installer) fetch(link Link, rawURL string) ([]byte, http.Header, error) {
	response, err := i.Client.Get(rawURL)
	if err != nil {
		return nil, nil, link.redact(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, nil, link.redact(err)
	}
	if response.StatusCode == http.StatusNotFound {
		return nil, nil, i18n.New("the portal does not know this link; it may have been replaced")
	}
	if response.StatusCode != http.StatusOK {
		return nil, nil, i18n.Errorf("the portal answered %s", response.Status)
	}
	return body, response.Header, nil
}

func (i *Installer) manifest(link Link) (*trust.Manifest, error) {
	payload, err := i.get(link, link.base+"/files/manifest.json")
	if err != nil {
		return nil, err
	}
	signature, err := i.get(link, link.base+"/files/manifest.json.sig")
	if err != nil {
		return nil, err
	}
	return trust.Verify(payload, signature, i.Keys)
}

func (i *Installer) download(link Link, manifest *trust.Manifest, file string) ([]byte, error) {
	entry, ok := manifest.Lookup(file)
	if !ok {
		return nil, i18n.Errorf("the release has no %s", file)
	}
	data, err := i.get(link, link.base+"/files/"+file)
	if err != nil {
		return nil, err
	}
	if err := entry.Check(data); err != nil {
		return nil, err
	}
	return data, nil
}

func (i *Installer) installSingBox(link Link, manifest *trust.Manifest, platform string) error {
	archive := fmt.Sprintf("sing-box/sing-box-%s-%s.%s", manifest.SingBox, platform, archiveSuffix(i.OS))
	fmt.Fprintf(i.Log, i18n.T("Downloading sing-box %s for %s...\n"), manifest.SingBox, platform)
	data, err := i.download(link, manifest, archive)
	if err != nil {
		return err
	}
	return extractSingBox(data, i.OS, i.Layout.Bin())
}

// archiveSuffix names the kind of archive sing-box releases for an OS.
func archiveSuffix(goos string) string {
	if goos == "windows" {
		return "zip"
	}
	return "tar.gz"
}

// extractSingBox writes the binary and the library the naive outbound loads
// from beside it, and nothing else the archive holds.
func extractSingBox(archive []byte, goos, bin string) error {
	binary, library := "sing-box", "libcronet.so"
	if goos == "windows" {
		binary, library = "sing-box.exe", "libcronet.dll"
	}
	wanted := map[string]os.FileMode{binary: 0o755, library: 0o644}
	found := false
	write := func(name string, reader io.Reader) error {
		mode, ok := wanted[path.Base(name)]
		if !ok {
			return nil
		}
		data, err := io.ReadAll(reader)
		if err != nil {
			return err
		}
		if err := paths.WriteFile(filepath.Join(bin, path.Base(name)), data, mode); err != nil {
			return err
		}
		found = found || path.Base(name) == binary
		return nil
	}
	var err error
	if goos == "windows" {
		err = eachZipFile(archive, write)
	} else {
		err = eachTarFile(archive, write)
	}
	if err != nil {
		return err
	}
	if !found {
		return i18n.New("the sing-box archive holds no sing-box binary")
	}
	return nil
}

// eachTarFile calls visit with each regular file in a tar.gz archive.
func eachTarFile(archive []byte, visit func(name string, reader io.Reader) error) error {
	compressed, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return i18n.Errorf("read the sing-box archive: %w", err)
	}
	reader := tar.NewReader(compressed)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return i18n.Errorf("read the sing-box archive: %w", err)
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		if err := visit(header.Name, reader); err != nil {
			return err
		}
	}
}

// eachZipFile calls visit with each file in a zip archive.
func eachZipFile(archive []byte, visit func(name string, reader io.Reader) error) error {
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return i18n.Errorf("read the sing-box archive: %w", err)
	}
	for _, file := range reader.File {
		if file.FileInfo().IsDir() {
			continue
		}
		content, err := file.Open()
		if err != nil {
			return i18n.Errorf("read the sing-box archive: %w", err)
		}
		err = visit(file.Name, content)
		content.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (i *Installer) installRules(link Link, manifest *trust.Manifest) error {
	for _, file := range manifest.Files {
		if !strings.HasPrefix(file.Path, "rules/") {
			continue
		}
		if path.Clean(file.Path) != file.Path || strings.Contains(file.Path, "\\") {
			return i18n.New("invalid rule snapshot path")
		}
		data, err := i.download(link, manifest, file.Path)
		if err != nil {
			return err
		}
		if err := paths.WriteFile(filepath.Join(i.Layout.Data, filepath.FromSlash(file.Path)), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// fetchConfig returns the subscription's envelope and the traffic count header.
func (i *Installer) fetchConfig(link Link, singBoxVersion string) (*Envelope, string, error) {
	envelope, header, err := i.fetchEnvelope(link, singBoxVersion)
	if err != nil {
		return nil, "", err
	}
	return envelope, header.Get(UsageHeader), nil
}

// FetchTun returns the additive Linux TUN config from the same subscription
// envelope. The field is optional so older portals keep working.
func (i *Installer) FetchTun(link Link, singBoxVersion string) ([]byte, error) {
	envelope, _, err := i.fetchEnvelope(link, singBoxVersion)
	if err != nil {
		return nil, err
	}
	if len(envelope.ConfigTun) == 0 || string(envelope.ConfigTun) == "null" {
		return nil, i18n.New("the portal does not provide a Linux TUN config; update the portal")
	}
	return envelope.ConfigTun, nil
}

func (i *Installer) fetchEnvelope(link Link, singBoxVersion string) (*Envelope, http.Header, error) {
	query := url.Values{"format": {"sbc"}, "os": {i.OS}, "sing-box": {singBoxVersion}}
	body, header, err := i.fetch(link, link.base+"?"+query.Encode())
	if err != nil {
		return nil, nil, err
	}
	var envelope Envelope
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, nil, i18n.Errorf("read the subscription: %w", err)
	}
	if envelope.Version != 1 {
		return nil, nil, i18n.Errorf("subscription version %d is not supported; upgrade sbc", envelope.Version)
	}
	return &envelope, header, nil
}

// NewClient returns the HTTP client sbc uses. It ignores proxy variables, since
// the proxy they name may be the one being installed, strips Referer headers on
// redirects, and refuses cross-origin or scheme-changing redirects.
func NewClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &http.Client{
		Transport: transport,
		Timeout:   2 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			req.Header.Del("Referer")
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			if len(via) == 0 || !isAllowedLinkURL(req.URL) ||
				req.URL.Scheme != via[0].URL.Scheme ||
				!strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				return i18n.New("refusing redirect from subscription link")
			}
			return nil
		},
	}
}

// ReadLink returns the saved subscription link.
func ReadLink(layout paths.Layout) (Link, error) {
	data, err := os.ReadFile(layout.Link())
	if err != nil {
		return Link{}, i18n.New("sbc is not installed; run 'sbc install'")
	}
	return ParseLink(string(data))
}

// ApplyConfig checks patched config bytes with sing-box, writes config.json
// atomically, and restarts sing-box if restart is non-nil. On restart or
// readiness failure it restores previous bytes and restarts the old config.
func ApplyConfig(layout paths.Layout, current, patched []byte, restart, ready func() error) error {
	if err := os.MkdirAll(layout.Config, 0o700); err != nil {
		return err
	}
	stagedFile, err := os.CreateTemp(layout.Config, ".config.json.new-*")
	if err != nil {
		return err
	}
	staged := stagedFile.Name()
	_ = stagedFile.Close()
	defer os.Remove(staged)
	if err := paths.WriteFile(staged, patched, 0o600); err != nil {
		return err
	}
	if err := singbox.Check(layout.SingBox(), layout.Data, staged); err != nil {
		return err
	}
	if err := paths.WriteFile(layout.ConfigFile(), patched, 0o600); err != nil {
		return err
	}
	if restart == nil {
		return nil
	}
	if err := restart(); err == nil {
		if ready == nil || ready() == nil {
			return nil
		}
	}
	if err := paths.WriteFile(layout.ConfigFile(), current, 0o600); err != nil {
		return err
	}
	if err := restart(); err != nil {
		return err
	}
	if ready != nil {
		if err := ready(); err != nil {
			return err
		}
	}
	return ErrConfigRollback
}

// ErrConfigRollback signals that a new config failed startup and the previous
// config was restored cleanly.
var ErrConfigRollback = errors.New("config rollback")

// Refresh fetches the subscription config and applies it when it changed.
// A new config must pass `sing-box check`, and when sing-box does not come back
// up with it, the previous config is restored. It reports whether the config
// changed and returns the fetched envelope.
func (i *Installer) Refresh(link Link, restart func() error, ready func() error) (RefreshResult, error) {
	current, err := os.ReadFile(i.Layout.ConfigFile())
	if err != nil {
		return RefreshResult{}, i18n.New("sbc is not installed; run 'sbc install'")
	}
	local, err := singbox.ReadLocal(current)
	if err != nil {
		return RefreshResult{}, err
	}
	if bw, ok, err := singbox.LoadHysteria2Bandwidth(i.Layout.Hysteria2File()); err != nil {
		return RefreshResult{}, err
	} else if ok {
		local.Hysteria2 = bw
	}
	version, err := os.ReadFile(i.Layout.SingBoxVersion())
	if err != nil {
		return RefreshResult{}, i18n.New("the installed sing-box version is unknown; run 'sbc install'")
	}
	query := url.Values{"format": {"sbc"}, "os": {i.OS}, "sing-box": {strings.TrimSpace(string(version))}}
	request, err := http.NewRequest(http.MethodGet, link.base+"?"+query.Encode(), nil)
	if err != nil {
		return RefreshResult{}, link.redact(err)
	}
	if etag, err := os.ReadFile(i.Layout.ETag()); err == nil {
		request.Header.Set("If-None-Match", strings.TrimSpace(string(etag)))
	}
	response, err := i.Client.Do(request)
	if err != nil {
		return RefreshResult{}, link.redact(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return RefreshResult{}, link.redact(err)
	}
	// The count comes with an unchanged config too.
	if response.StatusCode == http.StatusOK || response.StatusCode == http.StatusNotModified {
		i.saveUsage(response.Header.Get(UsageHeader))
	}
	switch response.StatusCode {
	case http.StatusNotModified:
		return RefreshResult{}, nil
	case http.StatusOK:
	case http.StatusNotFound:
		return RefreshResult{}, i18n.New("the portal does not know this link; it may have been replaced")
	default:
		return RefreshResult{}, i18n.Errorf("the portal answered %s", response.Status)
	}
	var envelope Envelope
	if err := json.Unmarshal(body, &envelope); err != nil || envelope.Version != 1 {
		return RefreshResult{}, i18n.New("the subscription is not one this sbc reads; upgrade sbc")
	}
	patched, err := singbox.Patch(envelope.Config, local)
	if err != nil {
		return RefreshResult{}, err
	}
	etag := response.Header.Get("ETag")
	if bytes.Equal(patched, current) {
		if _, err := syncHysteria2SubscriptionBaseline(i.Layout.Hysteria2File(), envelope.Config); err != nil {
			return RefreshResult{}, err
		}
		return RefreshResult{Envelope: &envelope}, paths.WriteFile(i.Layout.ETag(), []byte(etag+"\n"), 0o600)
	}
	rollbackOverride, err := syncHysteria2SubscriptionBaseline(i.Layout.Hysteria2File(), envelope.Config)
	if err != nil {
		return RefreshResult{}, err
	}
	if err := ApplyConfig(i.Layout, current, patched, restart, ready); err != nil {
		restoreErr := rollbackOverride()
		if errors.Is(err, ErrConfigRollback) {
			err = i18n.New("sing-box did not start with the new config, so the previous one is back")
		}
		return RefreshResult{}, errors.Join(err, restoreErr)
	}
	return RefreshResult{ConfigChanged: true, Envelope: &envelope}, paths.WriteFile(i.Layout.ETag(), []byte(etag+"\n"), 0o600)
}

func syncHysteria2SubscriptionBaseline(path string, portalConfig []byte) (func() error, error) {
	noop := func() error { return nil }
	override, ok, err := singbox.LoadHysteria2Override(path)
	if err != nil || !ok {
		return noop, err
	}
	subBW, _, err := singbox.ReadHysteria2Bandwidth(portalConfig)
	if err != nil {
		return noop, err
	}
	if override.Subscription() == subBW {
		return noop, nil
	}
	prev, err := os.ReadFile(path)
	if err != nil {
		return noop, err
	}
	override.SubscriptionUpMbps = subBW.UpMbps
	override.SubscriptionDownMbps = subBW.DownMbps
	if err := singbox.SaveHysteria2Override(path, override); err != nil {
		return noop, err
	}
	return func() error {
		return paths.WriteFile(path, prev, 0o600)
	}, nil
}

func stageSyncedHysteria2Override(live, staged paths.Layout, portalConfig []byte, cand *Candidate) error {
	override, ok, err := singbox.LoadHysteria2Override(live.Hysteria2File())
	if err != nil || !ok {
		return err
	}
	subBW, _, err := singbox.ReadHysteria2Bandwidth(portalConfig)
	if err != nil {
		return err
	}
	if override.Subscription() == subBW {
		return nil
	}
	override.SubscriptionUpMbps = subBW.UpMbps
	override.SubscriptionDownMbps = subBW.DownMbps
	if err := singbox.SaveHysteria2Override(staged.Hysteria2File(), override); err != nil {
		return err
	}
	cand.files[live.Hysteria2File()] = staged.Hysteria2File()
	return nil
}

// Available reports what the release offers that this machine lacks.
type Available struct {
	SBC     string
	SingBox string
}

// Any reports whether anything is newer.
func (a Available) Any() bool { return a.SBC != "" || a.SingBox != "" }

// CheckUpgrade compares the release's signed manifest with what is installed.
func (i *Installer) CheckUpgrade(link Link, sbcVersion string) (Available, *trust.Manifest, error) {
	manifest, err := i.manifest(link)
	if err != nil {
		return Available{}, nil, err
	}
	var available Available
	if manifest.SBC != sbcVersion {
		available.SBC = manifest.SBC
	}
	installed, _ := os.ReadFile(i.Layout.SingBoxVersion())
	if manifest.SingBox != strings.TrimSpace(string(installed)) {
		available.SingBox = manifest.SingBox
	}
	return available, manifest, nil
}
