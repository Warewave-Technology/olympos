package backup

import (
	"fmt"
	"time"

	"github.com/Warewave-Technology/olympos/internal/blob"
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
