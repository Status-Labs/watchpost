// Package jobs runs the scheduled work: syncs and cleanup. Jobs run inside the
// server, or from an outside scheduler that calls /api/cron/<name>.
package jobs

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"log/slog"
	"net/http"
	"runtime/debug"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Status-Labs/watchpost/internal/db"
	"github.com/Status-Labs/watchpost/internal/httpx"
)

type Job struct {
	Name string
	// Runs at every multiple of Every since midnight UTC, plus Offset.
	Every, Offset time.Duration
	Timeout       time.Duration
	Run           func(context.Context) (any, error)
}

// next is the first scheduled time after now.
func (j Job) next(now time.Time) time.Time {
	t := now.UTC().Truncate(j.Every).Add(j.Offset)
	for !t.After(now) {
		t = t.Add(j.Every)
	}
	return t
}

type Runner struct {
	q    *db.Queries
	jobs []Job
}

func NewRunner(pool *pgxpool.Pool, jobs ...Job) *Runner { return &Runner{db.New(pool), jobs} }

// Start runs every job on its schedule until ctx ends, then waits for running
// jobs to stop. Several instances can run at once: a database lease picks one.
func (r *Runner) Start(ctx context.Context) {
	var wg sync.WaitGroup
	for _, j := range r.jobs {
		wg.Go(func() {
			// Catch up right away: the lease skips jobs that ran recently.
			for next := time.Now(); ; next = j.next(time.Now()) {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Until(next)):
					// A little under the interval, so timer jitter never skips a run.
					if _, _, err := r.run(ctx, j, j.Every*8/10); err != nil {
						slog.Error("job failed", "job", j.Name, "error", err)
					}
				}
			}
		})
	}
	wg.Wait()
}

// run takes the job's lease and runs it. ran is false when another instance has
// the lease or the job last started less than minGap ago.
func (r *Runner) run(ctx context.Context, j Job, minGap time.Duration) (result any, ran bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, j.Timeout)
	defer cancel()
	n, err := r.q.AcquireLease(ctx, db.AcquireLeaseParams{
		Name: j.Name, LeaseSeconds: (j.Timeout + time.Minute).Seconds(), MinGapSeconds: minGap.Seconds(),
	})
	if err != nil || n == 0 {
		return nil, false, err
	}
	defer func() {
		if p := recover(); p != nil {
			slog.Error("job panicked", "job", j.Name, "panic", p, "stack", string(debug.Stack()))
		}
		release, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := r.q.ReleaseLease(release, j.Name); err != nil {
			slog.Error("release job lease", "job", j.Name, "error", err)
		}
	}()
	start := time.Now()
	result, err = j.Run(ctx)
	if err == nil {
		slog.Info("job done", "job", j.Name, "took", time.Since(start).Round(time.Millisecond), "result", result)
	}
	return result, true, err
}

// Register adds GET /api/cron/<name> for each job, protected by the secret.
func (r *Runner) Register(mux *http.ServeMux, secret string) {
	for _, j := range r.jobs {
		mux.HandleFunc("GET /api/cron/"+j.Name, func(w http.ResponseWriter, req *http.Request) {
			httpx.Private(w)
			if !Authorized(req, secret) {
				httpx.JSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			// Finish even if the scheduler hangs up.
			result, ran, err := r.run(context.WithoutCancel(req.Context()), j, 0)
			switch {
			case err != nil:
				httpx.ServerError(w, "cron "+j.Name, err)
			case !ran:
				httpx.JSON(w, http.StatusConflict, map[string]string{"error": "already_running"})
			default:
				httpx.JSON(w, http.StatusOK, result)
			}
		})
	}
}

const minSecretLength = 32

// Authorized checks `Authorization: Bearer <secret>` in constant time. A missing
// or short secret turns the endpoints off.
func Authorized(r *http.Request, secret string) bool {
	if len(secret) < minSecretLength {
		return false
	}
	given := sha256.Sum256([]byte(r.Header.Get("Authorization")))
	want := sha256.Sum256([]byte("Bearer " + secret))
	return subtle.ConstantTimeCompare(given[:], want[:]) == 1
}
