package main

import (
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"fmt"
)

// Finality describes the consensus status of a stored block.
type Finality uint8

const (
	FinalityUnsafe Finality = iota
	FinalitySafe
	FinalityFinalized
)

// SyncState describes the state-machine mode of the synchronizer.
type SyncState uint8

const (
	StateSyncing SyncState = iota
	StateFinalized
	StateReorgDetected
)

var (
	ErrLinkBroken        = errors.New("parent hash link broken")
	ErrFinalityViolation = errors.New("attempted rollback of finalized block")
	ErrInvalidLog        = errors.New("invalid event log")
	ErrChainIDMismatch   = errors.New("chain id mismatch")
	ErrNetwork           = errors.New("transient network error")
)

type ChainBlock struct {
	Number     uint64
	Hash       string
	ParentHash string
	Logs       []EventLog
	Finality   Finality
}

func makeBlockHash(num uint64, parent string) string {
	buf := make([]byte, 0, 8+len(parent))
	buf = append(buf,
		byte(num>>56), byte(num>>48), byte(num>>40), byte(num>>32),
		byte(num>>24), byte(num>>16), byte(num>>8), byte(num),
	)
	buf = append(buf, parent...)
	sum := sha3.Sum256(buf)
	return hex.EncodeToString(sum[:])
}

type LogKey struct {
	BlockHash string
	TxHash    string
	LogIndex  uint32
}

// ReorgEvent records a rollback operation in the audit journal.
type ReorgEvent struct {
	OldTip   uint64
	Ancestor uint64
	Removed  uint64
}

// MemoryStore enforces the chain invariants atomically in memory.
type MemoryStore struct {
	chainID  uint64
	blocks   []ChainBlock
	logs     map[LogKey]EventLog
	journal  []ReorgEvent
	safeNum  uint64
	finNum   uint64
	halted   string
	anchorAt uint64
}

func NewMemoryStore(chainID uint64) *MemoryStore {
	return &MemoryStore{
		chainID: chainID,
		logs:    make(map[LogKey]EventLog),
	}
}

func (s *MemoryStore) Append(b ChainBlock) error {
	if s.halted != "" {
		return errors.New(s.halted)
	}
	for _, l := range b.Logs {
		if l.TxHash == "" || l.Address == "" {
			return ErrInvalidLog
		}
	}
	if len(s.blocks) > 0 {
		prev := s.blocks[len(s.blocks)-1]
		if b.Number != prev.Number+1 || b.ParentHash != prev.Hash {
			return ErrLinkBroken
		}
	} else {
		s.anchorAt = b.Number
	}
	// Never trust caller-supplied finality on append; mark only via consensus tags.
	b.Finality = FinalityUnsafe
	s.blocks = append(s.blocks, b)
	for _, l := range b.Logs {
		key := LogKey{BlockHash: b.Hash, TxHash: l.TxHash, LogIndex: l.LogIndex}
		s.logs[key] = l // idempotent upsert
	}
	return nil
}

func (s *MemoryStore) RollbackTo(ancestor uint64) error {
	if len(s.blocks) == 0 {
		return nil
	}
	if ancestor < s.finNum {
		s.halted = ErrFinalityViolation.Error()
		return ErrFinalityViolation
	}
	oldTip := s.blocks[len(s.blocks)-1].Number
	if ancestor >= oldTip {
		return nil
	}
	cut := len(s.blocks)
	for i := len(s.blocks) - 1; i >= 0; i-- {
		if s.blocks[i].Number <= ancestor {
			break
		}
		cut = i
	}
	for _, b := range s.blocks[cut:] {
		for _, l := range b.Logs {
			delete(s.logs, LogKey{BlockHash: b.Hash, TxHash: l.TxHash, LogIndex: l.LogIndex})
		}
	}
	removed := uint64(len(s.blocks) - cut)
	s.blocks = s.blocks[:cut]
	if s.safeNum > ancestor {
		s.safeNum = ancestor
	}
	s.journal = append(s.journal, ReorgEvent{
		OldTip:   oldTip,
		Ancestor: ancestor,
		Removed:  removed,
	})
	return nil
}

func (s *MemoryStore) MarkFinality(safe, finalized uint64) {
	if finalized > s.finNum {
		s.finNum = finalized
	}
	if safe > s.safeNum {
		s.safeNum = safe
	}
	for i := range s.blocks {
		if s.blocks[i].Number <= s.finNum {
			s.blocks[i].Finality = FinalityFinalized
		} else if s.blocks[i].Number <= s.safeNum {
			s.blocks[i].Finality = FinalitySafe
		}
	}
}

func (s *MemoryStore) CheckInvariants() error {
	for i, b := range s.blocks {
		if i > 0 {
			if b.Number != s.blocks[i-1].Number+1 || b.ParentHash != s.blocks[i-1].Hash {
				return fmt.Errorf("I1 violated at height %d", b.Number)
			}
		}
		for _, l := range b.Logs {
			if _, ok := s.logs[LogKey{BlockHash: b.Hash, TxHash: l.TxHash, LogIndex: l.LogIndex}]; !ok {
				return fmt.Errorf("missing log for block %d", b.Number)
			}
		}
	}
	return nil
}

// ChainSource provides blocks and consensus tags to the synchronizer.
type ChainSource interface {
	ChainID() uint64
	Head() (uint64, error)
	Heads() (safe, finalized uint64, hasTags bool, err error)
	BlockByNumber(num uint64) (ChainBlock, bool, error)
}

// Syncer implements the finite-state synchronizer with rollback to common ancestor.
type Syncer struct {
	chainID uint64
	src     ChainSource
	store   *MemoryStore
	state   SyncState
}

func NewSyncer(chainID uint64, src ChainSource, store *MemoryStore) *Syncer {
	return &Syncer{chainID: chainID, src: src, store: store, state: StateSyncing}
}

func (sy *Syncer) Step() error {
	if sy.src.ChainID() != sy.chainID {
		return ErrChainIDMismatch
	}
	head, err := sy.src.Head()
	if err != nil {
		return err
	}
	safe, fin, hasTags, err := sy.src.Heads()
	if err != nil {
		return err
	}
	// If local store already has a tip ahead of a lagging replica, ignore stale view.
	if len(sy.store.blocks) > 0 && head < sy.store.blocks[len(sy.store.blocks)-1].Number {
		return nil
	}
	// Verify finality consistency against stored finalized blocks.
	if hasTags && sy.store.finNum > 0 && fin >= sy.store.finNum {
		for i := len(sy.store.blocks) - 1; i >= 0; i-- {
			b := sy.store.blocks[i]
			if b.Finality != FinalityFinalized {
				continue
			}
			remote, ok, err := sy.src.BlockByNumber(b.Number)
			if err != nil {
				return err
			}
			if ok && remote.Hash != b.Hash {
				sy.store.halted = ErrFinalityViolation.Error()
				return ErrFinalityViolation
			}
		}
	}
	// Check if tip still matches canonical chain; if not, switch to ReorgDetected and roll back.
	if len(sy.store.blocks) > 0 {
		tip := sy.store.blocks[len(sy.store.blocks)-1]
		remote, ok, err := sy.src.BlockByNumber(tip.Number)
		if err != nil {
			return err
		}
		if ok && remote.Hash != tip.Hash {
			sy.state = StateReorgDetected
			ancestor := uint64(0)
			for i := len(sy.store.blocks) - 1; i >= 0; i-- {
				loc := sy.store.blocks[i]
				r, found, err := sy.src.BlockByNumber(loc.Number)
				if err != nil {
					return err
				}
				if found && r.Hash == loc.Hash {
					ancestor = loc.Number
					break
				}
			}
			if err := sy.store.RollbackTo(ancestor); err != nil {
				return err
			}
		}
	}
	// Append next block in sequence.
	nextNum := uint64(1)
	if len(sy.store.blocks) > 0 {
		nextNum = sy.store.blocks[len(sy.store.blocks)-1].Number + 1
	}
	if nextNum <= head {
		sy.state = StateSyncing
		b, ok, err := sy.src.BlockByNumber(nextNum)
		if err != nil {
			return err
		}
		if ok {
			if err := sy.store.Append(b); err != nil {
				return err
			}
		}
	}
	if hasTags && len(sy.store.blocks) > 0 {
		tipNum := sy.store.blocks[len(sy.store.blocks)-1].Number
		s := min(safe, tipNum)
		f := min(fin, tipNum)
		if f > sy.store.finNum || s > sy.store.safeNum {
			sy.store.MarkFinality(s, f)
			sy.state = StateFinalized
		}
	}
	return nil
}

func retryBackoff(attempt int, baseMs, maxMs int) int {
	delay := baseMs
	for i := 0; i < attempt && delay < maxMs; i++ {
		delay *= 2
	}
	if delay > maxMs {
		return maxMs
	}
	return delay
}
