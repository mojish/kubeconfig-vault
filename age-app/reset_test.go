package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func resetFixture(t *testing.T) (*service, string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "kcv-reset-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := &service{state: filepath.Join(dir, "vault")}
	client := filepath.Join(dir, "client")
	for _, id := range []string{strings.Repeat("a", 32), strings.Repeat("b", 32)} {
		generation := filepath.Join(s.state, "generations", id)
		if err := os.MkdirAll(generation, 0700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"metadata.json", "kubeconfig", "vault.age"} {
			if err := writeNew(filepath.Join(generation, name), []byte("synthetic")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.Symlink("generations/"+strings.Repeat("b", 32), filepath.Join(s.state, "current")); err != nil {
		t.Fatal(err)
	}
	if err := writeNew(filepath.Join(s.state, "daemon.lock"), nil); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", client)
	return s, client
}

func TestResetDetachesKnownClientAndCanBeRepeated(t *testing.T) {
	s, client := resetFixture(t)
	if err := writeNew(s.receipt(client), []byte(noOriginalReceipt)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(s.state, "current", "kubeconfig"), client); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := run([]string{"--state-dir", s.state, "reset", "--yes"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{s.state, client} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s still present: %v", path, err)
		}
	}
}

func TestResetPreflightPreservesEveryGeneration(t *testing.T) {
	for _, problem := range []string{"open edit", "interrupted edit", "unknown nested file", "foreign symlink", "other receipt", "extra receipt", "missing rollback", "noninteractive", "invalid args"} {
		t.Run(problem, func(t *testing.T) {
			s, client := resetFixture(t)
			write := func(path string, data []byte) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := writeNew(path, data); err != nil {
					t.Fatal(err)
				}
			}
			args := []string{client, "--yes"}
			switch problem {
			case "open edit":
				write(s.editPath(), nil)
			case "interrupted edit":
				write(s.pendingEditPath(), nil)
			case "unknown nested file":
				write(filepath.Join(s.state, "generations", strings.Repeat("b", 32), "keep"), nil)
			case "foreign symlink":
				if err := os.Symlink(t.TempDir(), filepath.Join(s.state, "edit")); err != nil {
					t.Fatal(err)
				}
			case "other receipt":
				write(s.receipt(client+"2"), nil)
			case "extra receipt":
				write(s.receipt(client), nil)
				write(s.receipt(client+"2"), nil)
			case "missing rollback":
				write(s.receipt(client), make([]byte, 32))
			case "invalid args":
				args = []string{"--force"}
			case "noninteractive":
				args = nil
			}
			if err := s.resetCommand(args); err == nil {
				t.Fatal("reset accepted unsafe state")
			}
			for _, id := range []string{strings.Repeat("a", 32), strings.Repeat("b", 32)} {
				if _, err := os.Stat(filepath.Join(s.state, "generations", id, "vault.age")); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestResetStateLockExcludesWriters(t *testing.T) {
	s, _ := resetFixture(t)
	lock, err := lockStateDirectory(s.state, unix.LOCK_EX)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := s.serve(); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("serve got %v", err)
	}
	if _, err := lockStateDirectory(s.state, unix.LOCK_SH); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("writer got %v", err)
	}
}

func TestResetCanFinishInterruptedDeletion(t *testing.T) {
	s, _ := resetFixture(t)
	if err := writeNew(filepath.Join(s.state, resetMarker), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.serve(); err == nil || !strings.Contains(err.Error(), "interrupted vault reset") {
		t.Fatalf("serve got %v", err)
	}
	if err := os.Remove(filepath.Join(s.state, "daemon.lock")); err != nil {
		t.Fatal(err)
	}
	if err := s.resetCommand([]string{"--yes"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(s.state); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reset state survived")
	}
}

func TestResetLeavesUnrelatedOrEmptyStateDirectory(t *testing.T) {
	s := &service{state: privateTemp(t)}
	if err := s.resetCommand([]string{"--yes"}); err != nil {
		t.Fatal(err)
	}
	// Unrelated software can use a private file with this generic name.
	if err := writeNew(filepath.Join(s.state, "daemon.lock"), []byte("other app")); err != nil {
		t.Fatal(err)
	}
	if err := s.resetCommand([]string{"--yes"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.state, "daemon.lock")); err != nil {
		t.Fatal(err)
	}
	if err := writeNew(filepath.Join(s.state, "my-backup.age"), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.resetCommand([]string{"--yes"}); err == nil {
		t.Fatal("unexpected backup accepted")
	}
	if _, err := os.Stat(filepath.Join(s.state, "my-backup.age")); err != nil {
		t.Fatal(err)
	}
}
