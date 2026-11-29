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
	"strings"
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
// readiness, and cleans temporary backups when live state is healthy.
func Apply(opts Options) (resultErr error) {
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
	ownerCreated, err := ensureOwner(opts)
	if err != nil {
		return err
	}
	keepBackups := false
	defer func() {
		if resultErr != nil && ownerCreated && !keepBackups {
			_ = removeIfPresent(opts.Paths.Owner)
		}
	}()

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
	if err := opts.Chown(checkPath, 0, gid); err != nil {
		_ = os.Remove(checkPath)
		return err
	}
	if err := os.Chmod(checkPath, 0o640); err != nil {
		_ = os.Remove(checkPath)
		return err
	}
	checkErr := runSingBoxCheck(opts.Runner, uid, gid, candidate.BinaryDir, candidate.Binary, candidate.StateDir, checkPath)
	_ = os.Remove(checkPath)
	if checkErr != nil {
		return i18n.New("the TUN candidate did not pass sing-box check. Live files were not changed")
	}

	backupBin := opts.Paths.BinaryDir + ".backup"
	backupCfg := opts.Paths.ConfigDir + ".backup"
	backupUnit := opts.Paths.Unit + ".backup"
	for _, existing := range []string{backupBin, backupCfg, backupUnit} {
		if _, statErr := os.Lstat(existing); statErr == nil {
			return i18n.New("unresolved TUN backup files exist; restore or remove .backup paths before retrying")
		} else if !os.IsNotExist(statErr) {
			return statErr
		}
	}

	wasActive := opts.Runner.Run(tools.Systemctl, "is-active", "--quiet", ServiceName) == nil
	wasEnabled := opts.Runner.Run(tools.Systemctl, "is-enabled", "--quiet", ServiceName) == nil
	if wasActive {
		if err := opts.Runner.Run(tools.Systemctl, "stop", ServiceName); err != nil {
			return i18n.New("the TUN service did not stop")
		}
	}

	cleanBackups := func() {
		_ = os.RemoveAll(backupBin)
		_ = os.RemoveAll(backupCfg)
		_ = os.Remove(backupUnit)
	}
	defer func() {
		if !keepBackups {
			cleanBackups()
		}
	}()

	var haveBackupBin, haveBackupCfg, haveBackupUnit bool
	var replacedBin, replacedCfg, wroteUnit bool
	rollback := func(cause error) error {
		var recovery error
		if wroteUnit || wasActive {
			disableErr := opts.Runner.Run(tools.Systemctl, "disable", "--now", ServiceName)
			_, activeState, unitFileState, showErr := queryUnitState(opts.Runner, tools.Systemctl)
			if disableErr != nil || showErr != nil || !unitStoppedAndDisabled(activeState, unitFileState) {
				keepBackups = true
				return errors.Join(cause, i18n.New("TUN stop is unconfirmed. Capture may remain active. Run 'sbc tun off' again"))
			}
			_ = removeIfPresent(opts.Paths.Active)
		}
		if haveBackupBin {
			if err := os.RemoveAll(opts.Paths.BinaryDir); err != nil {
				recovery = errors.Join(recovery, err)
			} else if err := os.Rename(backupBin, opts.Paths.BinaryDir); err != nil {
				recovery = errors.Join(recovery, err)
			}
		} else if replacedBin {
			if err := os.RemoveAll(opts.Paths.BinaryDir); err != nil {
				recovery = errors.Join(recovery, err)
			}
		}
		if haveBackupCfg {
			if err := os.RemoveAll(opts.Paths.ConfigDir); err != nil {
				recovery = errors.Join(recovery, err)
			} else if err := os.Rename(backupCfg, opts.Paths.ConfigDir); err != nil {
				recovery = errors.Join(recovery, err)
			}
		} else if replacedCfg {
			if err := os.RemoveAll(opts.Paths.ConfigDir); err != nil {
				recovery = errors.Join(recovery, err)
			}
		}
		if wroteUnit {
			if haveBackupUnit {
				if err := copyFileAtomic(backupUnit, opts.Paths.Unit, 0o644, 0, 0, opts.Chown); err != nil {
					recovery = errors.Join(recovery, err)
				}
			} else if err := removeIfPresent(opts.Paths.Unit); err != nil {
				recovery = errors.Join(recovery, err)
			}
			if err := opts.Runner.Run(tools.Systemctl, "daemon-reload"); err != nil {
				recovery = errors.Join(recovery, err)
			}
		}
		if recovery == nil {
			if wasActive && wasEnabled {
				if err := ensureActiveMarker(opts.Paths, opts.Chown); err != nil {
					recovery = errors.Join(recovery, err)
				} else if err := opts.Runner.Run(tools.Systemctl, "enable", "--now", ServiceName); err != nil {
					recovery = errors.Join(recovery, err)
				}
			} else if wasActive {
				if err := ensureActiveMarker(opts.Paths, opts.Chown); err != nil {
					recovery = errors.Join(recovery, err)
				} else if err := opts.Runner.Run(tools.Systemctl, "start", ServiceName); err != nil {
					recovery = errors.Join(recovery, err)
				}
			} else if wasEnabled {
				if err := opts.Runner.Run(tools.Systemctl, "enable", ServiceName); err != nil {
					recovery = errors.Join(recovery, err)
				}
			}
		}
		if recovery != nil {
			keepBackups = true
			return errors.Join(cause, recovery)
		}
		return cause
	}

	if haveBackupBin, err = moveIfExists(opts.Paths.BinaryDir, backupBin); err != nil {
		return rollback(err)
	}
	if haveBackupCfg, err = moveIfExists(opts.Paths.ConfigDir, backupCfg); err != nil {
		return rollback(err)
	}
	if haveBackupUnit, err = copyIfExists(opts.Paths.Unit, backupUnit, opts.Chown); err != nil {
		return rollback(err)
	}

	if err := os.Rename(nextBin, opts.Paths.BinaryDir); err != nil {
		return rollback(err)
	}
	replacedBin = true
	if err := os.Rename(nextCfg, opts.Paths.ConfigDir); err != nil {
		return rollback(err)
	}
	replacedCfg = true
	if err := writeUnit(opts); err != nil {
		return rollback(err)
	}
	wroteUnit = true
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

// StopOptions configures a root-side TUN stop or transition cleanup.
type StopOptions struct {
	Paths    Paths
	Runner   Runner
	LookPath func(string) (string, error)
	Euid     func() int
}

// Commit cleans up retired transactional control files left by older sbc
// binaries during a cross-version TUN upgrade.
func Commit(opts StopOptions) error {
	if opts.Paths.ConfigDir == "" {
		opts.Paths = DefaultPaths()
	}
	if opts.Euid == nil {
		opts.Euid = os.Geteuid
	}
	if opts.Euid() != 0 {
		return i18n.New("Linux TUN setup must run as root")
	}
	unlock, err := acquireRootLock(opts.Paths)
	if err != nil {
		return err
	}
	defer unlock()
	return CleanRetiredControl(opts.Paths)
}

func queryUnitState(runner Runner, systemctl string) (loadState, activeState, unitFileState string, err error) {
	out, err := runner.Output(
		systemctl, "show",
		"--property=LoadState,ActiveState,UnitFileState",
		"--value", ServiceName,
	)
	if err != nil {
		return "", "", "", err
	}
	lines := strings.Split(strings.TrimRight(out, "\r\n"), "\n")
	field := func(index int) string {
		if index < len(lines) {
			return strings.TrimSpace(lines[index])
		}
		return ""
	}
	return field(0), field(1), field(2), nil
}

func unitStoppedAndDisabled(activeState, unitFileState string) bool {
	switch activeState {
	case "", "inactive", "failed":
	default:
		return false
	}
	switch unitFileState {
	case "", "disabled", "masked", "static":
		return true
	default:
		return false
	}
}

// Stop disables and stops the TUN service, confirms it is inactive and disabled,
// and removes the active marker, owner manifest, and any retired control files.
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
	unconfirmed := i18n.New("TUN stop is unconfirmed. Capture may remain active. Run 'sbc tun off' again")
	loadState, activeState, unitFileState, err := queryUnitState(opts.Runner, tools.Systemctl)
	if err != nil {
		return unconfirmed
	}
	unitPresent := loadState != "not-found" || !unitStoppedAndDisabled(activeState, unitFileState)
	if unitPresent {
		if err := opts.Runner.Run(tools.Systemctl, "disable", "--now", ServiceName); err != nil {
			return unconfirmed
		}
	}
	_, activeState, unitFileState, err = queryUnitState(opts.Runner, tools.Systemctl)
	if err != nil || !unitStoppedAndDisabled(activeState, unitFileState) {
		return unconfirmed
	}
	if err := removeIfPresent(opts.Paths.Active); err != nil {
		return err
	}
	if err := removeIfPresent(opts.Paths.Owner); err != nil {
		return err
	}
	if legacyOwner := filepath.Join(opts.Paths.StateDir, "owner"); opts.Paths.StateDir != "" && legacyOwner != opts.Paths.Owner {
		_ = removeIfPresent(legacyOwner)
	}
	return CleanRetiredControl(opts.Paths)
}

func moveIfExists(src, dst string) (bool, error) {
	if _, err := os.Lstat(src); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if err := os.Rename(src, dst); err != nil {
		return false, err
	}
	return true, nil
}

func copyIfExists(src, dst string, chown func(string, int, int) error) (bool, error) {
	if _, err := os.Lstat(src); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if err := copyFileAtomic(src, dst, 0o644, 0, 0, chown); err != nil {
		return false, err
	}
	return true, nil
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

func ensureOwner(opts Options) (bool, error) {
	owner, err := ReadOwner(opts.Paths.Owner)
	if err == nil {
		if owner.UID != opts.OwnerUID {
			return false, i18n.Errorf(
				"Linux TUN is owned by %s; run 'sbc tun off' as that user first",
				owner.User,
			)
		}
		return false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := WriteOwner(opts.Paths.Owner, Owner{UID: opts.OwnerUID, User: opts.OwnerUser}); err != nil {
		return false, err
	}
	if err := opts.Chown(opts.Paths.Owner, 0, 0); err != nil {
		_ = removeIfPresent(opts.Paths.Owner)
		return false, err
	}
	if err := os.Chmod(opts.Paths.Owner, 0o640); err != nil {
		_ = removeIfPresent(opts.Paths.Owner)
		return false, err
	}
	return true, nil
}

func requireRealDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return i18n.New("staged TUN file must be a regular file")
	}
	return nil
}

func stageFiles(opts Options, gid int) error {
	if err := requireRealDir(opts.BinDir); err != nil {
		return i18n.Errorf("read the staged binary directory: %w", err)
	}
	if err := requireRealDir(opts.RulesDir); err != nil {
		return i18n.Errorf("read the staged rule snapshots: %w", err)
	}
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
	if err := copyRegularFromDir(filepath.Dir(opts.Config), filepath.Base(opts.Config), opts.Paths.Config, 0o640, 0, gid, opts.Chown); err != nil {
		return i18n.Errorf("stage the TUN config: %w", err)
	}
	return nil
}

func copyBinDir(opts Options, uid, gid int) error {
	dir, err := openStagedDir(opts.BinDir)
	if err != nil {
		return i18n.Errorf("read the staged binary directory: %w", err)
	}
	defer dir.Close()
	if err := dir.Walk(true, func(name string, mode os.FileMode, r io.Reader) error {
		targetMode := os.FileMode(0o644)
		if mode&0o111 != 0 {
			targetMode = 0o755
		}
		target := filepath.Join(opts.Paths.BinaryDir, name)
		return writeStreamAtomic(r, target, targetMode, uid, gid, opts.Chown)
	}); err != nil {
		return err
	}
	if _, err := os.Stat(opts.Paths.Binary); err != nil {
		return i18n.New("the staged TUN binary is missing")
	}
	return nil
}

func copyRules(opts Options, gid int) error {
	dir, err := openStagedDir(opts.RulesDir)
	if err != nil {
		return i18n.Errorf("read the staged rule snapshots: %w", err)
	}
	defer dir.Close()
	return dir.Walk(false, func(name string, _ os.FileMode, r io.Reader) error {
		target := filepath.Join(opts.Paths.RulesDir, name)
		return writeStreamAtomic(r, target, 0o640, 0, gid, opts.Chown)
	})
}

func writeUnit(opts Options) error {
	return writeStreamAtomic(strings.NewReader(Unit(opts.Paths)), opts.Paths.Unit, 0o644, 0, 0, opts.Chown)
}

func copyRegularFromDir(dirPath, name, target string, mode os.FileMode, uid, gid int, chown func(string, int, int) error) error {
	input, err := openRegularInDir(dirPath, name)
	if err != nil {
		return err
	}
	defer input.Close()
	return writeStreamAtomic(input, target, mode, uid, gid, chown)
}

func copyFileAtomic(source, target string, mode os.FileMode, uid, gid int, chown func(string, int, int) error) error {
	input, err := openRegularNoFollow(source)
	if err != nil {
		return err
	}
	defer input.Close()
	return writeStreamAtomic(input, target, mode, uid, gid, chown)
}

func writeStreamAtomic(input io.Reader, target string, mode os.FileMode, uid, gid int, chown func(string, int, int) error) error {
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
