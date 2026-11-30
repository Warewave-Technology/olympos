package backup

import (
	"context"
	"fmt"
	"time"

	"github.com/Warewave-Technology/olympos/internal/blob"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// lockUntil is when an object of tier written at from stops being locked,
// where its destination locks objects (blob.Locker, #79): the job's
// retention of that tier, Daily days, Weekly weeks or Monthly calendar
// months, and at least blob.ShortLock; a test copy blob.ShortLock. The
// lifecycle rule of the tier deletes the object once the lock has ended.
func lockUntil(tier string, ret Retention, from time.Time) (time.Time, error) {
	var until time.Time
	switch tier {
	case "test":
	case "daily":
		until = from.AddDate(0, 0, ret.Daily)
	case "weekly":
		until = from.AddDate(0, 0, 7*ret.Weekly)
	case "monthly":
		until = from.AddDate(0, ret.Monthly, 0)
	default:
		return time.Time{}, fmt.Errorf("no lock for tier %q", tier)
	}
	if short := from.Add(blob.ShortLock); until.Before(short) {
		until = short
	}
	return until, nil
}

// emitUnlocked emits backup.unlocked for every succeeded copy written to a
// destination that could not tell whether its bucket locks objects
// (copyResult.Unlocked, security review v0.5 #11): Olympos locked none of
// its objects, and until someone grants s3:GetBucketObjectLockConfiguration
// again that is said once per destination and day, not only by Test
// destination.
func emitUnlocked(ctx context.Context, q store.Querier, copies []copyResult, now time.Time) error {
	day := now.UTC().Format(time.DateOnly)
	for _, c := range copies {
		if c.Status != "succeeded" || !c.Unlocked {
			continue
		}
		if err := notify.Emit(ctx, q, notify.Event{
			Type:  notify.BackupUnlocked,
			Key:   notify.BackupUnlocked + ":" + c.DestinationID.String() + ":" + day,
			Title: "Backups to " + c.Name + " are written without an Object Lock of Olympos's own",
			Link:  "/settings/destinations?id=" + c.DestinationID.String(),
			Fields: map[string]string{
				"destination": c.Name,
				"reason":      blob.ErrLockConfigDenied.Error(),
			},
			Payload: map[string]any{"destination_id": c.DestinationID.String()},
		}); err != nil {
			return err
		}
	}
	return nil
}
