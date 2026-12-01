package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/xiaosq2000/sing-box-manager/internal/i18n"
	"github.com/xiaosq2000/sing-box-manager/internal/paths"
	"github.com/xiaosq2000/sing-box-manager/internal/singbox"
)

// Candidate holds validated files in a temporary directory ready to apply.
type Candidate struct {
	Layout        paths.Layout
	Envelope      *Envelope
	Upgraded      Available
	Pending       Available
	RestartNeeded bool
	stage         string
	keepStage     bool
	files         map[string]string
}

// Close removes the temporary staging directory unless recovery failed and
// previous backups must remain on disk.
func (c *Candidate) Close() {
	if c != nil && c.stage != "" && !c.keepStage {
		_ = os.RemoveAll(c.stage)
	}
}

// StageCandidate downloads and validates a refresh or upgrade candidate into a
// temporary directory without touching live files.
func (i *Installer) StageCandidate(link Link, sbcVersion string, upgrade bool, copyExistingBin bool) (_ *Candidate, result error) {
	available, manifest, err := i.CheckUpgrade(link, sbcVersion)
	if err != nil {
		return nil, err
	}
	installed, err := os.ReadFile(i.Layout.SingBoxVersion())
	if err != nil || strings.TrimSpace(string(installed)) == "" {
		return nil, i18n.New("the installed sing-box version is unknown; run 'sbc install'")
	}
	coreVersion := strings.TrimSpace(string(installed))
	if err = os.MkdirAll(i.Layout.Data, 0o700); err != nil {
		return nil, err
	}
	stage, err := os.MkdirTemp(i.Layout.Data, ".upgrade-")
	if err != nil {
		return nil, err
	}
	defer func() {
		if result != nil {
			_ = os.RemoveAll(stage)
		}
	}()
	candidate := *i
	candidate.Layout = paths.Layout{Config: filepath.Join(stage, "config"), Data: filepath.Join(stage, "data"), Exe: i.Layout.Exe}
	cand := &Candidate{Layout: candidate.Layout, Pending: available, stage: stage, files: map[string]string{}}
	if upgrade {
		cand.Upgraded = available
		cand.Pending = Available{}
		coreVersion = manifest.SingBox
	}
	current, err := os.ReadFile(i.Layout.ConfigFile())
	if err != nil {
		return nil, err
	}
	local, err := singbox.ReadLocal(current)
	if err != nil {
		return nil, err
	}
	if bw, ok, err := singbox.LoadHysteria2Bandwidth(i.Layout.Hysteria2File()); err != nil {
		return nil, err
	} else if ok {
		local.Hysteria2 = bw
	}
	checkBinary := i.Layout.SingBox()
	if cand.Upgraded.SingBox != "" {
		if err = candidate.installSingBox(link, manifest, i.OS+"-"+i.Arch); err != nil {
			return nil, err
		}
		checkBinary = candidate.Layout.SingBox()
	} else if copyExistingBin {
		if err = copyFlatDir(i.Layout.Bin(), candidate.Layout.Bin()); err != nil {
			return nil, err
		}
		checkBinary = candidate.Layout.SingBox()
	}
	if err = candidate.installRules(link, manifest); err != nil {
		return nil, err
	}
	if cand.Upgraded.SBC != "" {
		fmt.Fprintf(i.Log, i18n.T("Downloading sbc %s...\n"), manifest.SBC)
		data, err := i.download(link, manifest, "sbc/"+i.OS+"-"+i.Arch+"/sbc")
		if err != nil {
			return nil, err
		}
		if err = paths.WriteFile(candidate.Layout.SBC(), data, 0o755); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		output, checkErr := exec.CommandContext(ctx, candidate.Layout.SBC(), "version").Output()
		cancel()
		if checkErr != nil || strings.TrimSpace(string(output)) != "sbc "+manifest.SBC {
			return nil, i18n.New("the downloaded sbc failed its version check")
		}
		cand.files[i.Layout.SBC()] = candidate.Layout.SBC()
	}
	envelope, header, err := i.fetchEnvelope(link, coreVersion)
	if err != nil {
		return nil, err
	}
	patched, err := singbox.Patch(envelope.Config, local)
	if err != nil {
		return nil, err
	}
	if err = paths.WriteFile(candidate.Layout.ConfigFile(), patched, 0o600); err != nil {
		return nil, err
	}
	if err = singbox.Check(checkBinary, candidate.Layout.Data, candidate.Layout.ConfigFile()); err != nil {
		return nil, err
	}
	cand.Envelope = envelope
	cand.RestartNeeded = cand.Upgraded.SingBox != "" || !bytes.Equal(current, patched) || (i.OS == "windows" && cand.Upgraded.SBC != "")
	cand.files[i.Layout.ConfigFile()] = candidate.Layout.ConfigFile()
	if err = stageSyncedHysteria2Override(i.Layout, candidate.Layout, envelope.Config, cand); err != nil {
		return nil, err
	}
	for _, pair := range [][2]string{{candidate.Layout.Bin(), i.Layout.Bin()}, {filepath.Join(candidate.Layout.Data, "rules"), filepath.Join(i.Layout.Data, "rules")}} {
		if pair[0] == candidate.Layout.Bin() && cand.Upgraded.SingBox == "" {
			continue
		}
		if err = filepath.WalkDir(pair[0], func(path string, entry os.DirEntry, walkErr error) error {
			if os.IsNotExist(walkErr) {
				return nil
			}
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(pair[0], path)
			if err == nil {
				cand.files[filepath.Join(pair[1], rel)] = path
			}
			return err
		}); err != nil {
			return nil, err
		}
	}
	clientVersion := sbcVersion
	if upgrade {
		clientVersion = manifest.SBC
	}
	for _, entry := range []struct{ live, staged, value string }{
		{i.Layout.SBCVersion(), candidate.Layout.SBCVersion(), clientVersion + "\n"},
		{i.Layout.SingBoxVersion(), candidate.Layout.SingBoxVersion(), coreVersion + "\n"},
		{i.Layout.Usage(), candidate.Layout.Usage(), header.Get(UsageHeader) + "\n"},
	} {
		if err = paths.WriteFile(entry.staged, []byte(entry.value), 0o600); err != nil {
			return nil, err
		}
		cand.files[entry.live] = entry.staged
	}
	return cand, nil
}

// Preflight verifies that every destination file is either absent or a regular
// file before callers perform external side effects such as root TUN apply.
func (c *Candidate) Preflight() error {
	for path := range c.files {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return i18n.New("upgrade destination is not a regular file")
		}
	}
	return nil
}

// Apply writes all staged files atomically, keeping in-command backups in the
// temp staging dir and restoring them if any write, restart, or readiness check fails.
func (c *Candidate) Apply(layout paths.Layout, restart, ready func() error) error {
	destinations := make([]string, 0, len(c.files))
	for path := range c.files {
		destinations = append(destinations, path)
	}
	sort.Strings(destinations)
	backups := make(map[string]string, len(destinations))
	for index, path := range destinations {
		backups[path] = ""
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return i18n.New("upgrade destination is not a regular file")
		}
		backup := filepath.Join(c.stage, "previous", fmt.Sprint(index))
		if err = copyFile(path, backup); err != nil {
			return err
		}
		backups[path] = backup
	}
	restore := func() error {
		var result error
		for _, dest := range destinations {
			source := backups[dest]
			if source == "" {
				if err := os.Remove(dest); err != nil && !os.IsNotExist(err) {
					result = errors.Join(result, err)
				}
			} else if err := replaceFile(source, dest); err != nil {
				result = errors.Join(result, err)
			}
		}
		return result
	}
	rollback := func(cause error) error {
		recovery := restore()
		if recovery == nil && c.RestartNeeded && restart != nil {
			recovery = errors.Join(recovery, restart())
			if recovery == nil && ready != nil {
				recovery = ready()
			}
		}
		if recovery != nil {
			c.keepStage = true
			return errors.Join(cause, recovery)
		}
		return i18n.Errorf("Upgrade failed. The previous binaries and configuration were restored: %w", cause)
	}
	for _, path := range destinations {
		if err := replaceFile(c.files[path], path); err != nil {
			return rollback(err)
		}
	}
	if c.RestartNeeded && restart != nil {
		if err := restart(); err != nil {
			return rollback(err)
		}
		if ready != nil {
			if err := ready(); err != nil {
				return rollback(err)
			}
		}
	}
	_ = os.Remove(layout.ETag())
	return nil
}

// Upgrade downloads and validates all candidates before changing live files.
// A failed write, restart or readiness check restores binaries and configuration.
func (i *Installer) Upgrade(link Link, sbcVersion string, restart, ready func() error) (Available, error) {
	available, _, err := i.CheckUpgrade(link, sbcVersion)
	if err != nil || !available.Any() {
		return available, err
	}
	cand, err := i.StageCandidate(link, sbcVersion, true, false)
	if err != nil {
		return Available{}, err
	}
	defer cand.Close()
	if err := cand.Apply(i.Layout, restart, ready); err != nil {
		return Available{}, err
	}
	return cand.Upgraded, nil
}

func copyFlatDir(source, destination string) error {
	entries, err := os.ReadDir(source)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if err = copyFile(filepath.Join(source, entry.Name()), filepath.Join(destination, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(source, destination string) error {
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return i18n.New("upgrade source is not a regular file")
	}
	if err = os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return err
	}
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, info.Mode().Perm())
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}

func replaceFile(source, destination string) error {
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	return paths.WriteFile(destination, data, info.Mode().Perm())
}
