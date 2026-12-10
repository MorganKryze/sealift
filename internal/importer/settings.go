package importer

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/MorganKryze/sealift/archive"
)

// DefaultTokenHeader is the header the access token is read from when the settings name none.
const DefaultTokenHeader = "X-Access-Token"

const (
	// maxSettingsBytes is the largest settings file LoadSettings reads: 64 KiB.
	maxSettingsBytes = 64 << 10
	// maxSecretBytes is the largest password or key file LoadSettings reads: 64 KiB.
	maxSecretBytes = 64 << 10
	redacted       = "[redacted]"
	// pypiFormat is the Nexus format of the repository pip archives publish to.
	pypiFormat = "pypi"
)

// ErrNoPipRepository is the reason a pip archive is refused when the settings name no pip repository.
var ErrNoPipRepository = errors.New("the settings name no pip repository: set nexus.pip.repository")

var (
	repositoryName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	unknownField   = regexp.MustCompile(`field (\w+) not found`)
	// headerName holds the token characters of RFC 9110.
	headerName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
)

// Secret is a credential. It prints as "[redacted]" however it is formatted.
type Secret []byte

// String returns the redaction marker.
func (Secret) String() string { return redacted }

// GoString returns the redaction marker.
func (Secret) GoString() string { return redacted }

// MarshalJSON returns the redaction marker.
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalText returns the redaction marker.
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// Format prints the redaction marker under every verb.
func (Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// Settings are the values the import reads from its settings file.
type Settings struct {
	NexusURL   *url.URL
	Repository string
	User       string
	Password   Secret
	CAFile     string
	// Pip is the repository pip archives publish to; nil when the file has no nexus.pip section.
	Pip *PipRepository
	// Format is the Nexus format the client checks and uploads as: empty for npm, or "pypi".
	Format string
	// PublicKey is the only key a manifest signature may verify with, and
	// PublicKeySHA256 its fingerprint, as the reports and the screens show it.
	PublicKey       ed25519.PublicKey
	PublicKeySHA256 string
	// Token is the realm the import service checks tokens against; nil when the file has no token section.
	Token *TokenSettings
	// MinIO is the store the import service lists; nil when the file has no minio section.
	MinIO *MinIOSettings
	// Files names the settings file and every file it points to, as the
	// field that names each: a command must not write over any of them.
	Files []NamedFile
}

// PipRepository is the pypi hosted repository pip archives publish to.
type PipRepository struct {
	Repository string
	User       string // nexus.user when nexus.pip names none
	Password   Secret // nexus.passwordFile's content when nexus.pip names none
}

// ForPip returns the settings a pip import publishes with: the pip
// repository, its user and password, and the pypi format.
func (s Settings) ForPip() (Settings, error) {
	if s.Pip == nil {
		return Settings{}, ErrNoPipRepository
	}
	s.Repository, s.User, s.Password, s.Format = s.Pip.Repository, s.Pip.User, s.Pip.Password, pypiFormat
	return s, nil
}

// NamedFile is a path and the settings field that names it.
type NamedFile struct{ Field, Path string }

// MinIOSettings name the MinIO endpoint the import service reads and the service key it signs with.
type MinIOSettings struct {
	URL                  *url.URL
	Region               string
	AccessKey, SecretKey Secret
	CAFile               string
}

// TokenSettings name the realm whose tokens the import service accepts.
type TokenSettings struct {
	KeySetURL        *url.URL
	Issuer, Audience string
	CAFile           string
	Header           string // canonical; DefaultTokenHeader when the file names none
}

// CheckService returns a *SettingsError naming what the import service needs
// and the file lacks.
func (s Settings) CheckService() error {
	if s.Token == nil {
		return settingsErr("token", "is required for the import service")
	}
	return nil
}

// SettingsError names the field or file that is wrong, never a value.
type SettingsError struct {
	Field, Reason string
}

func (e *SettingsError) Error() string { return e.Field + " " + e.Reason }

func settingsErr(field, reason string) error { return &SettingsError{Field: field, Reason: reason} }

type rawSettings struct {
	Nexus struct {
		URL          string `yaml:"url"`
		Repository   string `yaml:"repository"`
		User         string `yaml:"user"`
		PasswordFile string `yaml:"passwordFile"`
		CAFile       string `yaml:"caFile"`
		Pip          *struct {
			Repository   string `yaml:"repository"`
			User         string `yaml:"user"`
			PasswordFile string `yaml:"passwordFile"`
		} `yaml:"pip"`
	} `yaml:"nexus"`
	PublicKeyFile string `yaml:"publicKeyFile"`
	Token         *struct {
		KeySetURL string  `yaml:"keySetUrl"`
		Issuer    string  `yaml:"issuer"`
		Audience  string  `yaml:"audience"`
		CAFile    string  `yaml:"caFile"`
		Header    *string `yaml:"header"`
	} `yaml:"token"`
	MinIO *struct {
		URL           string `yaml:"url"`
		Region        string `yaml:"region"`
		AccessKeyFile string `yaml:"accessKeyFile"`
		SecretKeyFile string `yaml:"secretKeyFile"`
		CAFile        string `yaml:"caFile"`
	} `yaml:"minio"`
}

// LoadSettings reads a settings file. Relative paths in it resolve from the
// file's directory. Each secret file loses one trailing newline.
func LoadSettings(path string) (Settings, error) {
	data, err := readBounded(path, maxSettingsBytes)
	if err != nil {
		return Settings{}, readError("settings file", err)
	}
	var raw rawSettings
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		// The YAML error is not repeated: a parser may quote a value.
		if m := unknownField.FindStringSubmatch(err.Error()); m != nil {
			return Settings{}, settingsErr(m[1], "is an unknown field")
		}
		return Settings{}, settingsErr("settings file", "is not valid settings YAML")
	}
	for _, r := range []struct{ field, value string }{
		{"nexus.url", raw.Nexus.URL}, {"nexus.repository", raw.Nexus.Repository}, {"nexus.user", raw.Nexus.User},
		{"nexus.passwordFile", raw.Nexus.PasswordFile}, {"publicKeyFile", raw.PublicKeyFile},
	} {
		if r.value == "" {
			return Settings{}, settingsErr(r.field, "is required")
		}
	}
	u, err := parseURL("nexus.url", raw.Nexus.URL)
	if err != nil {
		return Settings{}, err
	}
	if err := checkRepository("nexus.repository", raw.Nexus.Repository); err != nil {
		return Settings{}, err
	}
	dir := filepath.Dir(path)
	password, err := readSecret("nexus.passwordFile", resolve(dir, raw.Nexus.PasswordFile))
	if err != nil {
		return Settings{}, err
	}
	key, err := readPublicKey(resolve(dir, raw.PublicKeyFile))
	if err != nil {
		return Settings{}, err
	}
	s := Settings{
		Files:    []NamedFile{{"the settings file", path}, {"nexus.passwordFile", resolve(dir, raw.Nexus.PasswordFile)}, {"publicKeyFile", resolve(dir, raw.PublicKeyFile)}},
		NexusURL: u, Repository: raw.Nexus.Repository, User: raw.Nexus.User, Password: password,
		PublicKey: key, PublicKeySHA256: archive.PublicKeySHA256(key),
	}
	if raw.Nexus.CAFile != "" {
		if s.CAFile, err = certFile("nexus.caFile", dir, raw.Nexus.CAFile); err != nil {
			return Settings{}, err
		}
		s.Files = append(s.Files, NamedFile{"nexus.caFile", s.CAFile})
	}
	if p := raw.Nexus.Pip; p != nil {
		if s.Pip, err = loadPip(dir, p.Repository, p.User, p.PasswordFile, s.User, s.Password); err != nil {
			return Settings{}, err
		}
		if p.PasswordFile != "" {
			s.Files = append(s.Files, NamedFile{"nexus.pip.passwordFile", resolve(dir, p.PasswordFile)})
		}
	}
	if raw.Token != nil {
		if s.Token, err = loadToken(dir, raw.Token.KeySetURL, raw.Token.Issuer, raw.Token.Audience, raw.Token.CAFile, raw.Token.Header); err != nil {
			return Settings{}, err
		}
	}
	if raw.MinIO != nil {
		m := raw.MinIO
		if s.MinIO, err = loadMinIO(dir, m.URL, m.Region, m.AccessKeyFile, m.SecretKeyFile, m.CAFile); err != nil {
			return Settings{}, err
		}
	}
	if s.Token != nil && s.Token.CAFile != "" {
		s.Files = append(s.Files, NamedFile{"token.caFile", s.Token.CAFile})
	}
	if s.MinIO != nil {
		s.Files = append(s.Files, NamedFile{"minio.accessKeyFile", resolve(dir, raw.MinIO.AccessKeyFile)}, NamedFile{"minio.secretKeyFile", resolve(dir, raw.MinIO.SecretKeyFile)})
		if s.MinIO.CAFile != "" {
			s.Files = append(s.Files, NamedFile{"minio.caFile", s.MinIO.CAFile})
		}
	}
	return s, nil
}

func checkRepository(field, name string) error {
	if !repositoryName.MatchString(name) {
		return settingsErr(field, "may hold only letters, digits, dots, hyphens and underscores")
	}
	return nil
}

// loadPip reads the nexus.pip section. Without its own user and password file,
// the pip repository takes the npm user and password.
func loadPip(dir, repository, user, passwordFile, npmUser string, npmPassword Secret) (*PipRepository, error) {
	switch {
	case repository == "":
		return nil, settingsErr("nexus.pip.repository", "is required")
	case user != "" && passwordFile == "":
		return nil, settingsErr("nexus.pip.passwordFile", "is required when nexus.pip.user is set")
	case user == "" && passwordFile != "":
		return nil, settingsErr("nexus.pip.user", "is required when nexus.pip.passwordFile is set")
	}
	if err := checkRepository("nexus.pip.repository", repository); err != nil {
		return nil, err
	}
	p := &PipRepository{Repository: repository, User: npmUser, Password: npmPassword}
	if user != "" {
		password, err := readSecret("nexus.pip.passwordFile", resolve(dir, passwordFile))
		if err != nil {
			return nil, err
		}
		p.User, p.Password = user, password
	}
	return p, nil
}

func loadMinIO(dir, rawURL, region, accessKeyFile, secretKeyFile, caFile string) (*MinIOSettings, error) {
	for _, r := range []struct{ field, value string }{
		{"minio.url", rawURL}, {"minio.accessKeyFile", accessKeyFile}, {"minio.secretKeyFile", secretKeyFile},
	} {
		if r.value == "" {
			return nil, settingsErr(r.field, "is required")
		}
	}
	u, err := parseURL("minio.url", rawURL)
	if err != nil {
		return nil, err
	}
	m := &MinIOSettings{URL: u, Region: region}
	if m.AccessKey, err = readSecret("minio.accessKeyFile", resolve(dir, accessKeyFile)); err != nil {
		return nil, err
	}
	if m.SecretKey, err = readSecret("minio.secretKeyFile", resolve(dir, secretKeyFile)); err != nil {
		return nil, err
	}
	if caFile != "" {
		if m.CAFile, err = certFile("minio.caFile", dir, caFile); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func loadToken(dir, keySetURL, issuer, audience, caFile string, header *string) (*TokenSettings, error) {
	for _, r := range []struct{ field, value string }{
		{"token.keySetUrl", keySetURL}, {"token.issuer", issuer}, {"token.audience", audience},
	} {
		if r.value == "" {
			return nil, settingsErr(r.field, "is required")
		}
	}
	u, err := parseURL("token.keySetUrl", keySetURL)
	if err != nil {
		return nil, err
	}
	t := &TokenSettings{KeySetURL: u, Issuer: issuer, Audience: audience, Header: DefaultTokenHeader}
	if header != nil {
		if t.Header, err = tokenHeader(*header); err != nil {
			return nil, err
		}
	}
	if caFile != "" {
		if t.CAFile, err = certFile("token.caFile", dir, caFile); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// tokenHeader returns the canonical form of a header name the token may travel in.
func tokenHeader(name string) (string, error) {
	switch {
	case name == "":
		return "", settingsErr("token.header", "is empty")
	case !headerName.MatchString(name):
		return "", settingsErr("token.header", "is not a valid header name")
	}
	canonical := http.CanonicalHeaderKey(name)
	switch canonical {
	case "Authorization", "Cookie", "Host":
		return "", settingsErr("token.header", "cannot be Authorization, Cookie or Host")
	}
	return canonical, nil
}

// certFile resolves a CA file path and checks that it opens.
func certFile(field, dir, p string) (string, error) {
	p = resolve(dir, p)
	f, err := openFile(p)
	if err != nil {
		return "", readError(field, err)
	}
	f.Close()
	return p, nil
}

func parseURL(field, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		// The parser's error quotes the URL, which may carry a password.
		return nil, settingsErr(field, "is not a valid URL")
	}
	switch {
	case u.User != nil:
		return nil, settingsErr(field, "must not carry a user name or password")
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, settingsErr(field, "must start with http or https")
	case u.Host == "":
		return nil, settingsErr(field, "must name a host")
	case u.RawQuery != "" || u.ForceQuery:
		return nil, settingsErr(field, "must not carry a query")
	case u.Fragment != "" || u.RawFragment != "" || strings.Contains(raw, "#"):
		return nil, settingsErr(field, "must not carry a fragment")
	}
	return u, nil
}

func resolve(dir, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dir, p)
}

func readSecret(field, path string) (Secret, error) {
	data, err := readBounded(path, maxSecretBytes)
	if err != nil {
		return nil, readError(field, err)
	}
	data = bytes.TrimSuffix(data, []byte("\n"))
	if len(data) == 0 {
		return nil, settingsErr(field, "points to an empty file")
	}
	return Secret(data), nil
}

// readPublicKey reads the trusted key file. Its error names the field and the
// problem, never the file's content.
func readPublicKey(path string) (ed25519.PublicKey, error) {
	const field = "publicKeyFile"
	data, err := readBounded(path, archive.MaxPublicKeySize)
	if err != nil {
		return nil, readError(field, err)
	}
	key, err := archive.ParsePublicKeyPEM(data)
	if err != nil {
		return nil, settingsErr(field, "is not one Ed25519 PUBLIC KEY PEM block: "+err.Error())
	}
	return key, nil
}

// errIsDir stands for a directory where a file was expected. Docker creates
// one when a bind mount names a file that does not exist.
var errIsDir = errors.New("it is a directory")

func openFile(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && info.IsDir() {
		err = errIsDir
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// readBounded reads a file of at most limit bytes.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := openFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errTooLarge{limit}
	}
	return data, nil
}

type errTooLarge struct{ limit int64 }

func (e errTooLarge) Error() string { return fmt.Sprintf("larger than %d bytes", e.limit) }

func readError(field string, err error) error {
	var big errTooLarge
	switch {
	case errors.As(err, &big):
		return settingsErr(field, "is "+big.Error())
	case errors.Is(err, fs.ErrNotExist):
		return settingsErr(field, "cannot be read: the file does not exist")
	case errors.Is(err, errIsDir):
		return settingsErr(field, "cannot be read: "+errIsDir.Error())
	case errors.Is(err, fs.ErrPermission):
		// The file often reads fine for whoever placed it; the ids say who failed.
		return settingsErr(field, fmt.Sprintf("cannot be read: permission denied for uid %d gid %d", os.Getuid(), os.Getgid()))
	default:
		return settingsErr(field, "cannot be read")
	}
}
