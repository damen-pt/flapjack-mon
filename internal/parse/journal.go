package parse

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
)

// The journal export format is what systemd-journal-upload sends and
// `journalctl -o export` writes. Entries are separated by an empty line.
// Each field is either "KEY=value\n" or, when the value is binary or holds
// a newline, "KEY\n" followed by a 64-bit little-endian length, the data
// and "\n".

const (
	maxJournalField = 4 << 20  // one field's value
	maxJournalEntry = 16 << 20 // all fields of one entry
)

// journalDrop are journal bookkeeping fields not worth keeping on every
// event. Fields that say who or what logged (_SYSTEMD_UNIT, _UID, _EXE,
// _CMDLINE, _BOOT_ID, _TRANSPORT, _AUDIT_*) stay, and so does
// _SYSTEMD_CGROUP, which names a Slurm job's cgroup (package activity).
var journalDrop = map[string]bool{
	"__CURSOR": true, "__MONOTONIC_TIMESTAMP": true, "__SEQNUM": true, "__SEQNUM_ID": true,
	"_MACHINE_ID": true, "_CAP_EFFECTIVE": true, "_SELINUX_CONTEXT": true,
	"_SOURCE_MONOTONIC_TIMESTAMP": true, "_SOURCE_BOOTTIME_TIMESTAMP": true, "_STREAM_ID": true,
	"_SYSTEMD_INVOCATION_ID": true, "INVOCATION_ID": true, "USER_INVOCATION_ID": true,
	"_SYSTEMD_SLICE": true, "_SYSTEMD_OWNER_UID": true, "_RUNTIME_SCOPE": true,
	"SYSLOG_TIMESTAMP": true, "CODE_FILE": true, "CODE_LINE": true, "CODE_FUNC": true, "TID": true,
	"_GID": true, "_SYSTEMD_USER_SLICE": true,
}

// ReadJournal reads journal export entries and calls each with one map per
// entry, field name to string value. It returns the number of entries.
func ReadJournal(r io.Reader, each func(map[string]any) error) (int, error) {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 64<<10)
	}
	n := 0
	m := map[string]any{}
	size := 0
	flush := func() error {
		if len(m) == 0 {
			return nil
		}
		if err := each(m); err != nil {
			return err
		}
		n++
		m = map[string]any{}
		size = 0
		return nil
	}
	for {
		line, err := readLine(br, maxJournalField)
		if err == io.EOF {
			if len(line) == 0 {
				return n, flush()
			}
		} else if err != nil {
			return n, err
		}
		if len(line) == 0 {
			if err := flush(); err != nil {
				return n, err
			}
			continue
		}
		if i := bytes.IndexByte(line, '='); i >= 0 {
			size += len(line)
			m[string(line[:i])] = string(line[i+1:])
		} else {
			// Binary field: the line is the name, a length and the data follow.
			// Copy the name first: line points into the reader's buffer.
			name := string(line)
			var lb [8]byte
			if _, err := io.ReadFull(br, lb[:]); err != nil {
				return n, fmt.Errorf("journal field %s: %w", name, err)
			}
			l := binary.LittleEndian.Uint64(lb[:])
			if l > maxJournalField {
				return n, fmt.Errorf("journal field %s: %d bytes is too large", name, l)
			}
			data := make([]byte, l+1)
			if _, err := io.ReadFull(br, data); err != nil {
				return n, fmt.Errorf("journal field %s: %w", name, err)
			}
			if data[l] != '\n' {
				return n, fmt.Errorf("journal field %s: no newline after data", name)
			}
			size += int(l)
			m[name] = string(data[:l])
		}
		if size > maxJournalEntry {
			return n, errors.New("journal entry too large")
		}
		if err == io.EOF {
			return n, flush()
		}
	}
}

// readLine reads up to '\n' (not included), failing on lines over max.
func readLine(br *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(buf)+len(chunk) > max+1 {
			return nil, errors.New("line too long")
		}
		if err == bufio.ErrBufferFull {
			buf = append(buf, chunk...)
			continue
		}
		if buf == nil {
			buf = chunk
		} else {
			buf = append(buf, chunk...)
		}
		if err != nil {
			return buf, err
		}
		return buf[:len(buf)-1], nil
	}
}

// FromJournal turns one journal entry into an event. remote is the
// sender's address, used when the entry has no _HOSTNAME.
func FromJournal(m map[string]any, remote string, now time.Time) event.Event {
	for k := range m {
		if journalDrop[k] {
			delete(m, k)
		}
	}
	return FromMap(m, "journal", remote, now)
}
