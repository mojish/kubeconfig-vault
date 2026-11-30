package main

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// Use the directory inode itself so the reset lock leaves no sidecar behind.
func lockStateDirectory(path string, mode int) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	if err = unix.Flock(fd, mode|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	info, err := f.Stat()
	current, pathErr := os.Lstat(path)
	if err != nil || pathErr != nil || !os.SameFile(info, current) {
		f.Close()
		return nil, errors.New("vault directory changed; retry the command")
	}
	return f, nil
}

var receiptName = regexp.MustCompile("^rollback-[a-f0-9]{64}\\.sha256(\\.restored)?$")

const resetMarker = ".kubeconfig-vault-resetting"

type resetPlan struct {
	files         []string
	receipt       string
	generation    string
	hasGeneration bool
	resuming      bool
}

// Names and file types suffice. Never follow an entry or decrypt a generation
// to decide what may be erased. Inspect the entire tree before unlinking.
func inspectReset(state string) (resetPlan, error) {
	var plan resetPlan
	err := fs.WalkDir(os.DirFS(state), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == "." {
			return err
		}
		parent, name := filepath.Split(path)
		parent = strings.TrimSuffix(parent, "/")
		switch {
		case parent == "" && receiptName.MatchString(name) && d.Type().IsRegular():
			base := strings.TrimSuffix(name, ".restored")
			if plan.receipt != "" && plan.receipt != base {
				return errors.New("multiple clients have rollback records; run kubeconfig-vault config unlink --kubeconfig FILE for each additional client, then retry reset")
			}
			plan.receipt = base
			return nil
		case parent == "" && (name == "current" || (strings.HasPrefix(name, ".current-") && validID.MatchString(strings.TrimPrefix(name, ".current-")))):
			target, err := os.Readlink(filepath.Join(state, path))
			id, ok := strings.CutPrefix(target, "generations/")
			if err != nil || !ok || !validID.MatchString(id) {
				return errors.New("unexpected generation link; reset stopped")
			}
			if name == "current" {
				plan.generation = id
			}
		case parent == "" && name == "daemon.lock" && d.Type().IsRegular():
			return nil
		case parent == "" && name == resetMarker && d.Type().IsRegular():
			plan.resuming = true
			return nil
		case parent == "" && name == "session.sock" && d.Type() == os.ModeSocket:
		case parent == "" && (name == "generations" || name == "edit") && d.IsDir():
		case parent == "edit" && (name == "kubeconfig" || name == "saving"):
			return errors.New("an unfinished plaintext edit exists; save it with kubeconfig-vault config lock or discard it with kubeconfig-vault config discard, then retry reset")
		case parent == "edit" && name == "generation" && d.Type().IsRegular():
		case parent == "generations" && validID.MatchString(name) && d.IsDir():
			plan.hasGeneration = true
		case strings.HasPrefix(parent, "generations/") && validID.MatchString(strings.TrimPrefix(parent, "generations/")) && d.Type().IsRegular() && (name == "kubeconfig" || name == "metadata.json" || name == "vault.age"):
		default:
			return fmt.Errorf("unexpected vault entry %q; move it somewhere safe before reset", path)
		}
		if d.IsDir() {
			if err := checkPrivateDir(filepath.Join(state, path)); err != nil {
				return err
			}
		}
		plan.files = append(plan.files, path)
		return nil
	})
	return plan, err
}

func (s *service) resetCommand(args []string) error {
	var file []string
	var yes bool
	for _, arg := range args {
		switch {
		case arg == "--yes" && !yes:
			yes = true
		case arg != "" && !strings.HasPrefix(arg, "-") && len(file) == 0:
			file = []string{arg}
		default:
			return errors.New("usage: kubeconfig-vault reset [FILE] [--yes]")
		}
	}
	info, err := os.Lstat(s.state)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stdout, "No local vault to reset.")
		return nil
	}
	if err != nil {
		return err
	}
	if err = checkPrivateDir(s.state); err != nil {
		return err
	}
	plan, err := inspectReset(s.state)
	if err != nil {
		return err
	}
	// "daemon.lock" is a generic name. For an otherwise empty directory,
	// only our interrupted-reset marker identifies previously erased state.
	// A stopped, unused directory is already ready for setup.
	if plan.generation == "" && !plan.hasGeneration && plan.receipt == "" && !plan.resuming {
		fmt.Fprintln(os.Stdout, "No saved vault to reset.")
		return nil
	}
	if _, err := os.Lstat(filepath.Join(s.state, "daemon.lock")); errors.Is(err, os.ErrNotExist) {
		if !plan.resuming {
			return errors.New("missing helper lock file; cannot identify this directory as vault state")
		}
	} else if err != nil {
		return err
	}
	path, err := setupPath(file)
	if err != nil {
		return err
	}
	// Older links may only have an adjacent plaintext rollback. Inspect the
	// selected entry even when there is no receipt. Its parent may never exist.
	var linked bool
	if _, err := os.Stat(filepath.Dir(path)); err == nil {
		entry, err := clientEntry(s.state, path)
		if err != nil {
			return err
		}
		linked = s.isLinked(entry)
		if plan.receipt == filepath.Base(s.receipt(entry)) {
			linked = true
		} else if plan.receipt != "" {
			return errors.New("another kubeconfig has a rollback record; pass its path to kubeconfig-vault reset FILE")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else if plan.receipt != "" {
		return errors.New("a client has a rollback record; pass its path to kubeconfig-vault reset FILE")
	}

	fmt.Fprintf(os.Stderr, "Reset permanently removes all saved vault generations in %q. Back up any changes you want to keep first.\n", s.state)
	if linked {
		fmt.Fprintf(os.Stderr, "Reset will undo setup for %q. Restoring its original plaintext may request your security key.\n", path)
	}
	if !yes {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return errors.New("reset requires terminal confirmation; for unattended use, pass --yes")
		}
		fmt.Fprint(os.Stderr, "Type reset to continue: ")
		answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil || strings.TrimSpace(answer) != "reset" {
			return errors.New("reset cancelled")
		}
	}
	if linked {
		current, statErr := os.Lstat(s.state)
		id, idErr := currentID(s.state)
		if statErr != nil || !os.SameFile(info, current) || idErr != nil || id != plan.generation {
			return errors.New("vault changed before unlink; retry reset")
		}
		if err := s.clientLink("unlink", []string{"--kubeconfig", path}); err != nil {
			return fmt.Errorf("could not detach the client; vault preserved: %w", err)
		}
	}
	if err := s.removeResetState(info, plan.generation); err != nil {
		return err
	}
	fmt.Fprintln(os.Stdout, "Local vault removed. Run kubeconfig-vault setup to start again.")
	return nil
}

func (s *service) removeResetState(original os.FileInfo, generation string) error {
	// A successful stop response means that all in-flight operations unwound.
	conn, err := s.runningConnection(time.Now().Add(statusTimeout))
	if err != nil {
		return err
	}
	if conn != nil {
		if _, err := exchangeRPC(conn, request{Op: "stop"}, time.Now().Add(statusTimeout)); err != nil {
			return fmt.Errorf("could not stop the helper; retry reset: %w", err)
		}
	}
	deadline := time.Now().Add(statusTimeout)
	var lock *os.File
	for {
		lock, err = lockStateDirectory(s.state, unix.LOCK_EX)
		if err == nil {
			// Older helpers use daemon.lock without locking the directory.
			if err = s.stoppedHelper(); err == nil {
				break
			}
			lock.Close()
		} else if !errors.Is(err, unix.EWOULDBLOCK) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("vault is busy or cannot be locked; close clients and retry reset: %w", err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	defer lock.Close()
	info, err := lock.Stat()
	if err != nil || !os.SameFile(info, original) {
		return errors.New("vault directory changed; retry reset")
	}
	plan, err := inspectReset(s.state)
	if err != nil {
		return err
	}
	if plan.receipt != "" || plan.generation != generation {
		return errors.New("vault or linked clients changed; retry reset")
	}
	root, err := os.OpenRoot(s.state)
	if err != nil {
		return err
	}
	defer root.Close()
	if exists, err := existsEntry(filepath.Join(s.state, resetMarker)); err != nil {
		return err
	} else if !exists {
		if err := writeNew(filepath.Join(s.state, resetMarker), nil); err != nil {
			return err
		}
		if err := syncDir(s.state); err != nil {
			return err
		}
	}
	// WalkDir returns parents before children. Remove individual known entries
	// so a newly introduced, unrelated file can never be recursively erased.
	slices.Reverse(plan.files)
	for _, path := range plan.files {
		if err := root.Remove(path); err != nil {
			return fmt.Errorf("reset incomplete; inspect the directory and retry: %w", err)
		}
	}
	if err := root.Remove("daemon.lock"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := syncDir(s.state); err != nil {
		return err
	}
	if err := root.Remove(resetMarker); err != nil {
		return err
	}
	if err := os.Remove(s.state); err != nil {
		return err
	}
	return syncDir(filepath.Dir(s.state))
}
