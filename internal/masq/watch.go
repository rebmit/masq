package masq

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/fsnotify/fsnotify"
)

const watchDebounce = 100 * time.Millisecond

// watchFiles monitors the parent directories of paths using OS file events
// (inotify on Linux, kqueue on macOS/BSD) and invokes onChange (debounced)
// whenever any watched file is written, created, renamed, or replaced via
// symlink swap. It blocks until ctx is canceled.
func watchFiles(ctx context.Context, paths []string, log *slog.Logger, onChange func()) error {
	return watchFilesWithReady(ctx, paths, log, nil, onChange)
}

func watchFilesWithReady(ctx context.Context, paths []string, log *slog.Logger, ready chan<- error, onChange func()) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		err = fmt.Errorf("masq: create file watcher: %w", err)
		if ready != nil {
			ready <- err
		}
		return err
	}
	defer watcher.Close()

	targets := make(map[string]struct{}, len(paths))
	dirs := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			err = fmt.Errorf("masq: resolve watch path %q: %w", p, err)
			if ready != nil {
				ready <- err
			}
			return err
		}
		targets[filepath.Clean(abs)] = struct{}{}
		dir := filepath.Dir(abs)
		if _, added := dirs[dir]; !added {
			if err := watcher.Add(dir); err != nil {
				err = fmt.Errorf("masq: watch directory %q: %w", dir, err)
				if ready != nil {
					ready <- err
				}
				return err
			}
			dirs[dir] = struct{}{}
		}
	}
	if ready != nil {
		ready <- nil
	}

	var debounce *time.Timer
	var debounceC <-chan time.Time
	resetDebounce := func() {
		if debounce == nil {
			debounce = time.NewTimer(watchDebounce)
			debounceC = debounce.C
			return
		}
		if !debounce.Stop() {
			select {
			case <-debounce.C:
			default:
			}
		}
		debounce.Reset(watchDebounce)
		debounceC = debounce.C
	}
	defer func() {
		if debounce != nil {
			debounce.Stop()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		case event, ok := <-watcher.Events:
			if !ok {
				return nil
			}
			if !event.Has(fsnotify.Write) && !event.Has(fsnotify.Create) && !event.Has(fsnotify.Rename) && !event.Has(fsnotify.Chmod) {
				continue
			}
			abs, err := filepath.Abs(event.Name)
			if err != nil {
				continue
			}
			if _, match := targets[filepath.Clean(abs)]; match {
				resetDebounce()
			}
		case err, ok := <-watcher.Errors:
			if !ok {
				return nil
			}
			log.Warn("file watcher error", "error", err)
		case <-debounceC:
			debounceC = nil
			onChange()
		}
	}
}
