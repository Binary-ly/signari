package provider

import (
	"errors"
	"sync"
)

// writeChain is the run of configuration versions this provider's own writes
// produced in this apply.
//
// The configuration version is the whole deployment's: every write anywhere
// bumps it, by one (the Admin API's mutateIf, engine/internal/adminapi/
// server.go). Each resource records the version its last read saw, and an
// update used to send exactly that. So in any apply that wrote twice, the
// second write was refused with 412: the first had moved the version past
// what the plan read, and the conflict reported was the apply's own.
//
// The fix keeps the guarantee and drops the false alarm. Writes go one at a
// time, and the provider remembers the versions (base, head] its own writes
// made. A resource read at a version from which every later bump was this
// apply's own is up to date, and its write is sent If-Match head. Anything
// else -- a write by a colleague, a pipeline or the console, before the apply
// or during it -- leaves a version the chain does not cover, and the write is
// sent the version the resource was read at, and refused, as before.
type writeChain struct {
	mu         sync.Mutex
	base, head int64
}

// covers reports whether this apply produced every step between two
// observations. A parallel resource may have advanced head again since
// the preview. The eventual write still checks the latest head.
func (c *writeChain) covers(before, after int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return before > 0 && before >= c.base && after > before && after <= c.head
}

// Terraform represents both null and unknown integers as zero when read
// with ValueInt64. Only an explicit creation has no previous observation.
type writeBase struct {
	version int64
	create  bool
}

func observed(v int64) writeBase { return writeBase{version: v} }
func creating() writeBase        { return writeBase{create: true} }

func (d *providerData) write(base writeBase, send func(ifMatch int64) (int64, error)) error {
	if !d.conditional {
		_, err := send(0)
		return err
	}
	read := base.version
	if !base.create && read <= 0 {
		return errors.New("no usable configuration version for this change. Refresh the resource and make a new plan. Check that the Admin API returns one strong ETag")
	}
	c := &d.chain
	c.mu.Lock()
	defer c.mu.Unlock()

	ifMatch := read
	if read > 0 && c.head > 0 && read >= c.base && read <= c.head {
		ifMatch = c.head
	}
	now, err := send(ifMatch)
	if err != nil || now <= 0 || now == ifMatch {
		return err
	}
	// A conditional write can advance by exactly one. A gap is not
	// evidence that all intervening versions came from this apply.
	if ifMatch > 0 && now != ifMatch+1 {
		c.base, c.head = 0, 0
		return nil
	}
	// An unconditional write held no precondition: what it covers is the
	// one bump it made.
	sent := ifMatch
	if sent == 0 {
		sent = now - 1
	}
	if c.head > 0 && sent == c.head {
		c.head = now
	} else {
		c.base, c.head = sent, now
	}
	return nil
}
