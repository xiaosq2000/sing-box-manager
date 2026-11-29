package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
	"github.com/xiaosq2000/sing-box-manager/internal/maintenance"
)

// Runner runs root-side commands. Run discards output so a checker cannot leak
// config values into the terminal or journal.
type Runner interface {
	Run(name string, args ...string) error
	Output(name string, args ...string) (string, error)
}

// ExecRunner runs commands for real.
type ExecRunner struct{}

func (ExecRunner) Run(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, name, args...)
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	return command.Run()
}

func (ExecRunner) Output(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	return string(output), nil
}

// Tools are the administrative programs the root helper uses.
type Tools struct {
	IP        string
	Useradd   string
	Systemctl string
}

func resolveTools(look func(string) (string, error)) (Tools, error) {
	if look == nil {
		look = sbinLookPath
	}
	var tools Tools
	for _, entry := range []struct {
		name   string
		target *string
	}{
		{"ip", &tools.IP},
		{"useradd", &tools.Useradd},
		{"systemctl", &tools.Systemctl},
	} {
		path, err := look(entry.name)
		if err != nil {
			return Tools{}, i18n.Errorf("Linux TUN needs %s, which was not found", entry.name)
		}
		*entry.target = path
	}
	return tools, nil
}

// Options configures one root-side TUN application.
type Options struct {
	Paths     Paths
	Config    string
	BinDir    string
	RulesDir  string
	OwnerUID  int
	OwnerUser string
	Selection Selection

	Runner      Runner
	Euid        func() int
	LookPath    func(string) (string, error)
	LookupUser  func(string) (*user.User, error)
	LookupGroup func(string) (*user.Group, error)
	Chown       func(string, int, int) error
	Verify      func(Paths, Runner, Tools, Selection) error
}

func withDefaults(opts Options) Options {
	if opts.Paths.ConfigDir == "" {
		opts.Paths = DefaultPaths()
	}
	if opts.Runner == nil {
		opts.Runner = ExecRunner{}
	}
	if opts.Euid == nil {
		opts.Euid = os.Geteuid
	}
	if opts.LookPath == nil {
		opts.LookPath = sbinLookPath
	}
	if opts.LookupUser == nil {
		opts.LookupUser = user.Lookup
	}
	if opts.LookupGroup == nil {
		opts.LookupGroup = user.LookupGroup
	}
	if opts.Chown == nil {
		opts.Chown = os.Chown
	}
	if opts.Verify == nil {
		opts.Verify = Verify
	}
	return opts
}

func acquireRootLock(p Paths) (func(), error) {
	for _, dir := range []string{filepath.Dir(p.ConfigDir), filepath.Dir(p.Lock)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			return nil, err
		}
	}
	return maintenance.LockPath(p.Lock)
}

// Apply validates the candidate with sing-box check, swaps it into place with a
// single temporary backup, enables and starts sbc-tun.service, verifies
// readiness, and always deletes the temporary backup afterward.
func Apply(opts Options) error {
	opts = withDefaults(opts)
	if opts.Euid() != 0 {
		return i18n.New("Linux TUN setup must run as root")
	}
	if opts.OwnerUID <= 0 {
		return i18n.New("the Linux TUN owner must be a user, not root")
	}
	if opts.Config == "" || opts.BinDir == "" || opts.RulesDir == "" {
		return i18n.New("the Linux TUN staging paths are incomplete")
	}
	unlock, err := acquireRootLock(opts.Paths)
	if err != nil {
		return err
	}
	defer unlock()
	tools, err := resolveTools(opts.LookPath)
	if err != nil {
		return err
	}
	uid, gid, err := ensureServiceUser(opts, tools)
	if err != nil {
		return err
	}
	if err := ensureDirs(opts, uid, gid); err != nil {
		return err
	}
	if err := ensureOwner(opts, gid); err != nil {
		return err
	}

	nextBin := opts.Paths.BinaryDir + ".next"
	nextCfg := opts.Paths.ConfigDir + ".next"
	_ = os.RemoveAll(nextBin)
	_ = os.RemoveAll(nextCfg)
	defer func() {
		_ = os.RemoveAll(nextBin)
		_ = os.RemoveAll(nextCfg)
	}()

	candidate := opts.Paths
	candidate.BinaryDir = nextBin
	candidate.Binary = filepath.Join(nextBin, "sing-box")
	candidate.ConfigDir = nextCfg
	candidate.Config = filepath.Join(nextCfg, "config.json")
	candidate.RulesDir = filepath.Join(nextCfg, "rules")
	staged := opts
	staged.Paths = candidate
	if err := ensureDir(candidate.ConfigDir, 0o750, 0, gid, opts.Chown); err != nil {
		return err
	}
	if err := stageFiles(staged, gid); err != nil {
		return err
	}
	if err := checkSelection(candidate.Config, opts.Selection); err != nil {
		return err
	}
	port, secret, err := ReadAPI(candidate.Config)
	if err != nil {
		return err
	}
	checkContent, _, err := PatchFile(candidate.Config, Local{
		APIPort:   port,
		APISecret: secret,
		CachePath: candidate.Cache,
		RulesDir:  candidate.RulesDir,
	})
	if err != nil {
		return err
	}
	checkPath := filepath.Join(candidate.ConfigDir, "check.json")
	if err := os.WriteFile(checkPath, checkContent, 0o640); err != nil {
		return err
	}
	checkErr := opts.Runner.Run(
		"env", "LD_LIBRARY_PATH="+candidate.BinaryDir,
		candidate.Binary, "check", "-D", candidate.StateDir, "-c", checkPath,
	)
	_ = os.Remove(checkPath)
	if checkErr != nil {
		return i18n.New("the TUN candidate did not pass sing-box check. Live files were not changed")
	}

	wasActive := opts.Runner.Run(tools.Systemctl, "is-active", "--quiet", ServiceName) == nil
	if wasActive {
		_ = opts.Runner.Run(tools.Systemctl, "stop", ServiceName)
	}

	backupBin := opts.Paths.BinaryDir + ".backup"
	backupCfg := opts.Paths.ConfigDir + ".backup"
	backupUnit := opts.Paths.Unit + ".backup"
	cleanBackups := func() {
		_ = os.RemoveAll(backupBin)
		_ = os.RemoveAll(backupCfg)
		_ = os.Remove(backupUnit)
	}
	cleanBackups()
	defer cleanBackups()

	haveBackupBin := moveIfExists(opts.Paths.BinaryDir, backupBin)
	haveBackupCfg := moveIfExists(opts.Paths.ConfigDir, backupCfg)
	haveBackupUnit := copyIfExists(opts.Paths.Unit, backupUnit, opts.Chown)

	rollback := func(cause error) error {
		_ = opts.Runner.Run(tools.Systemctl, "disable", "--now", ServiceName)
		_ = removeIfPresent(opts.Paths.Active)
		if wasActive {
			if haveBackupBin {
				_ = os.RemoveAll(opts.Paths.BinaryDir)
				_ = os.Rename(backupBin, opts.Paths.BinaryDir)
			}
			if haveBackupCfg {
				_ = os.RemoveAll(opts.Paths.ConfigDir)
				_ = os.Rename(backupCfg, opts.Paths.ConfigDir)
			}
			if haveBackupUnit {
				_ = copyFileAtomic(backupUnit, opts.Paths.Unit, 0o644, 0, 0, opts.Chown)
			}
			_ = opts.Runner.Run(tools.Systemctl, "daemon-reload")
			_ = opts.Runner.Run(tools.Systemctl, "enable", "--now", ServiceName)
		}
		return cause
	}

	if err := os.Rename(nextBin, opts.Paths.BinaryDir); err != nil {
		return rollback(err)
	}
	if err := os.Rename(nextCfg, opts.Paths.ConfigDir); err != nil {
		return rollback(err)
	}
	if err := writeUnit(opts); err != nil {
		return rollback(err)
	}
	if err := opts.Runner.Run(tools.Systemctl, "daemon-reload"); err != nil {
		return rollback(i18n.New("systemd could not reload the TUN unit"))
	}
	if err := ensureActiveMarker(opts.Paths, opts.Chown); err != nil {
		return rollback(err)
	}
	if err := opts.Runner.Run(tools.Systemctl, "enable", "--now", ServiceName); err != nil {
		return rollback(i18n.New("the TUN service did not start"))
	}
	if err := opts.Verify(opts.Paths, opts.Runner, tools, opts.Selection); err != nil {
		return rollback(i18n.Errorf("the TUN service failed verification: %w", err))
	}
	return nil
}

// StopOptions configures a root-side TUN stop.
type StopOptions struct {
	Paths    Paths
	Runner   Runner
	LookPath func(string) (string, error)
	Euid     func() int
}

// Stop disables and stops the TUN service and removes the active marker.
func Stop(opts StopOptions) error {
	if opts.Paths.ConfigDir == "" {
		opts.Paths = DefaultPaths()
	}
	if opts.Runner == nil {
		opts.Runner = ExecRunner{}
	}
	if opts.Euid == nil {
		opts.Euid = os.Geteuid
	}
	if opts.LookPath == nil {
		opts.LookPath = sbinLookPath
	}
	if opts.Euid() != 0 {
		return i18n.New("Linux TUN removal must run as root")
	}
	unlock, err := acquireRootLock(opts.Paths)
	if err != nil {
		return err
	}
	defer unlock()
	tools, err := resolveTools(opts.LookPath)
	if err != nil {
		return err
	}
	_ = opts.Runner.Run(tools.Systemctl, "disable", "--now", ServiceName)
	if opts.Runner.Run(tools.Systemctl, "is-active", "--quiet", ServiceName) == nil {
		return i18n.New("TUN stop is unconfirmed. Capture may remain active. Run 'sbc tun off' again")
	}
	return removeIfPresent(opts.Paths.Active)
}

func moveIfExists(src, dst string) bool {
	if _, err := os.Lstat(src); err != nil {
		return false
	}
	return os.Rename(src, dst) == nil
}

func copyIfExists(src, dst string, chown func(string, int, int) error) bool {
	if _, err := os.Stat(src); err != nil {
		return false
	}
	return copyFileAtomic(src, dst, 0o644, 0, 0, chown) == nil
}

func removeIfPresent(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func ensureActiveMarker(paths Paths, chown func(string, int, int) error) error {
	if err := os.MkdirAll(filepath.Dir(paths.Active), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(paths.Active, nil, 0o644); err != nil {
		return err
	}
	if err := chown(paths.Active, 0, 0); err != nil {
		return err
	}
	return os.Chmod(paths.Active, 0o644)
}

func ensureServiceUser(opts Options, tools Tools) (int, int, error) {
	account, err := opts.LookupUser(ServiceUser)
	if err != nil {
		if err := opts.Runner.Run(
			tools.Useradd, "--system", "--no-create-home",
			"--home-dir", opts.Paths.StateDir,
			"--shell", "/usr/sbin/nologin", "--user-group", ServiceUser,
		); err != nil {
			return 0, 0, i18n.New("could not create the sbc-tun service account")
		}
		account, err = opts.LookupUser(ServiceUser)
		if err != nil {
			return 0, 0, i18n.New("the sbc-tun service account is missing after creation")
		}
	}
	uid, err := ParseUID(account.Uid)
	if err != nil {
		return 0, 0, err
	}
	group, err := opts.LookupGroup(ServiceGroup)
	if err != nil {
		return 0, 0, i18n.New("the sbc-tun service group is missing")
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil || gid <= 0 {
		return 0, 0, i18n.New("the sbc-tun service group has an invalid ID")
	}
	return uid, gid, nil
}

func ensureDir(path string, mode os.FileMode, owner, group int, chown func(string, int, int) error) error {
	if err := os.MkdirAll(path, mode); err != nil {
		return i18n.Errorf("create %s: %w", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	if err := chown(path, owner, group); err != nil {
		return i18n.Errorf("set ownership of %s: %w", path, err)
	}
	return nil
}

func ensureDirs(opts Options, uid, gid int) error {
	for _, entry := range []struct {
		path  string
		mode  os.FileMode
		owner int
		group int
	}{
		{filepath.Dir(opts.Paths.ConfigDir), 0o755, 0, 0},
		{opts.Paths.ConfigDir, 0o750, 0, gid},
		{opts.Paths.RulesDir, 0o750, 0, gid},
		{opts.Paths.StateDir, 0o700, uid, gid},
		{opts.Paths.BinaryDir, 0o755, 0, 0},
	} {
		if err := ensureDir(entry.path, entry.mode, entry.owner, entry.group, opts.Chown); err != nil {
			return err
		}
	}
	return nil
}

func ensureOwner(opts Options, gid int) error {
	owner, err := ReadOwner(opts.Paths.Owner)
	if err == nil {
		if owner.UID != opts.OwnerUID {
			return i18n.Errorf(
				"Linux TUN is owned by %s; run 'sbc tun off' as that user first",
				owner.User,
			)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := WriteOwner(opts.Paths.Owner, Owner{UID: opts.OwnerUID, User: opts.OwnerUser}); err != nil {
		return err
	}
	if err := opts.Chown(opts.Paths.Owner, 0, gid); err != nil {
		return err
	}
	return os.Chmod(opts.Paths.Owner, 0o640)
}

func stageFiles(opts Options, gid int) error {
	if err := ensureDir(opts.Paths.BinaryDir, 0o755, 0, 0, opts.Chown); err != nil {
		return err
	}
	if err := copyBinDir(opts, 0, 0); err != nil {
		return err
	}
	if err := ensureDir(opts.Paths.RulesDir, 0o750, 0, gid, opts.Chown); err != nil {
		return err
	}
	if err := copyRules(opts, gid); err != nil {
		return err
	}
	if err := copyFileAtomic(opts.Config, opts.Paths.Config, 0o640, 0, gid, opts.Chown); err != nil {
		return i18n.Errorf("stage the TUN config: %w", err)
	}
	return nil
}

func copyBinDir(opts Options, uid, gid int) error {
	entries, err := os.ReadDir(opts.BinDir)
	if err != nil {
		return i18n.Errorf("read the staged binary directory: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if info.Mode()&0o111 != 0 {
			mode = 0o755
		}
		source := filepath.Join(opts.BinDir, entry.Name())
		target := filepath.Join(opts.Paths.BinaryDir, entry.Name())
		if err := copyFileAtomic(source, target, mode, uid, gid, opts.Chown); err != nil {
			return err
		}
	}
	if _, err := os.Stat(opts.Paths.Binary); err != nil {
		return i18n.New("the staged TUN binary is missing")
	}
	return nil
}

func copyRules(opts Options, gid int) error {
	entries, err := os.ReadDir(opts.RulesDir)
	if err != nil {
		return i18n.Errorf("read the staged rule snapshots: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return i18n.New("a TUN rule snapshot must be a file")
		}
		source := filepath.Join(opts.RulesDir, entry.Name())
		target := filepath.Join(opts.Paths.RulesDir, entry.Name())
		if err := copyFileAtomic(source, target, 0o640, 0, gid, opts.Chown); err != nil {
			return err
		}
	}
	return nil
}

func writeUnit(opts Options) error {
	if err := os.MkdirAll(filepath.Dir(opts.Paths.Unit), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(opts.Paths.Unit, []byte(Unit(opts.Paths)), 0o644); err != nil {
		return err
	}
	if err := opts.Chown(opts.Paths.Unit, 0, 0); err != nil {
		return err
	}
	return os.Chmod(opts.Paths.Unit, 0o644)
}

func copyFileAtomic(source, target string, mode os.FileMode, uid, gid int, chown func(string, int, int) error) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	staged, err := os.CreateTemp(filepath.Dir(target), "."+filepath.Base(target)+".tmp-")
	if err != nil {
		return err
	}
	name := staged.Name()
	defer os.Remove(name)
	if _, err := io.Copy(staged, input); err != nil {
		staged.Close()
		return err
	}
	if err := staged.Chmod(mode); err != nil {
		staged.Close()
		return err
	}
	if err := chown(name, uid, gid); err != nil {
		staged.Close()
		return err
	}
	if err := staged.Sync(); err != nil {
		staged.Close()
		return err
	}
	if err := staged.Close(); err != nil {
		return err
	}
	return os.Rename(name, target)
}

// PatchFile is Patch with a file input. It never modifies the input file.
func PatchFile(path string, local Local) ([]byte, []string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return Patch(data, local)
}
