package main

import (
	"crypto/sha3"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"
)

type EventLog struct {
	TxHash   string `json:"tx_hash"`
	LogIndex uint32 `json:"log_index"`
	Address  string `json:"address"`
	Payload  string `json:"payload"`
}

type Block struct {
	Number     uint64     `json:"number"`
	Hash       string     `json:"hash"`
	ParentHash string     `json:"parent_hash"`
	EventsRoot string     `json:"events_root"`
	Logs       []EventLog `json:"logs"`
}

type TamperScenario struct {
	ID         int    `json:"id"`
	Type       string `json:"type"` // header_break | payload_tamper | log_drop
	BlockIndex int    `json:"block_index"`
}

func hashBytes(data []byte) [32]byte {
	return sha3.Sum256(data)
}

func computeLogHash(l EventLog) [32]byte {
	buf := make([]byte, 0, len(l.TxHash)+4+len(l.Address)+len(l.Payload))
	buf = append(buf, l.TxHash...)
	buf = append(buf, byte(l.LogIndex>>24), byte(l.LogIndex>>16), byte(l.LogIndex>>8), byte(l.LogIndex))
	buf = append(buf, l.Address...)
	buf = append(buf, l.Payload...)
	return hashBytes(buf)
}

func computeXORChecksum(logs []EventLog) [32]byte {
	var acc [32]byte
	for _, l := range logs {
		h := computeLogHash(l)
		for i := 0; i < 32; i++ {
			acc[i] ^= h[i]
		}
	}
	return acc
}

func computeMerkleRoot(logs []EventLog) [32]byte {
	if len(logs) == 0 {
		return [32]byte{}
	}
	level := make([][32]byte, len(logs))
	for i, l := range logs {
		level[i] = computeLogHash(l)
	}
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		next := make([][32]byte, len(level)/2)
		var pair [64]byte
		for i := 0; i < len(level); i += 2 {
			copy(pair[:32], level[i][:])
			copy(pair[32:], level[i+1][:])
			next[i/2] = hashBytes(pair[:])
		}
		level = next
	}
	return level[0]
}

func computeHeaderHash(b Block) [32]byte {
	buf := make([]byte, 0, 8+len(b.ParentHash)+len(b.EventsRoot))
	buf = append(buf,
		byte(b.Number>>56), byte(b.Number>>48), byte(b.Number>>40), byte(b.Number>>32),
		byte(b.Number>>24), byte(b.Number>>16), byte(b.Number>>8), byte(b.Number),
	)
	buf = append(buf, b.ParentHash...)
	buf = append(buf, b.EventsRoot...)
	return hashBytes(buf)
}

func generateChain(numBlocks, logsPerBlock int, rng *rand.Rand) []Block {
	chain := make([]Block, numBlocks)
	prevHash := hex.EncodeToString(make([]byte, 32))
	for i := 0; i < numBlocks; i++ {
		logs := make([]EventLog, logsPerBlock)
		for j := 0; j < logsPerBlock; j++ {
			var raw [16]byte
			for k := range raw {
				raw[k] = byte(rng.UintN(256))
			}
			logs[j] = EventLog{
				TxHash:   hex.EncodeToString(raw[:]),
				LogIndex: uint32(j),
				Address:  fmt.Sprintf("0x%040x", rng.Uint64()),
				Payload:  fmt.Sprintf("event_data_%d_%d_%d", i, j, rng.Uint64()),
			}
		}
		root := computeMerkleRoot(logs)
		b := Block{
			Number:     uint64(i + 1),
			ParentHash: prevHash,
			EventsRoot: hex.EncodeToString(root[:]),
			Logs:       logs,
		}
		h := computeHeaderHash(b)
		b.Hash = hex.EncodeToString(h[:])
		prevHash = b.Hash
		chain[i] = b
	}
	return chain
}

func verifyBlock(mode int, prev Block, cur Block, expectedXOR [32]byte) bool {
	switch mode {
	case 0: // no verification
		return true
	case 1: // header hash link only
		wantParent := computeHeaderHash(prev)
		if cur.ParentHash != hex.EncodeToString(wantParent[:]) {
			return false
		}
		wantSelf := computeHeaderHash(cur)
		return cur.Hash == hex.EncodeToString(wantSelf[:])
	case 2: // header link + XOR log checksum
		if !verifyBlock(1, prev, cur, expectedXOR) {
			return false
		}
		gotXOR := computeXORChecksum(cur.Logs)
		return gotXOR == expectedXOR
	case 3: // header link + full Merkle root verification
		if !verifyBlock(1, prev, cur, expectedXOR) {
			return false
		}
		gotRoot := computeMerkleRoot(cur.Logs)
		return cur.EventsRoot == hex.EncodeToString(gotRoot[:])
	default:
		return false
	}
}

func meanAndCI(xs []float64) (mean, ci95 float64) {
	n := float64(len(xs))
	for _, x := range xs {
		mean += x
	}
	mean /= n
	var s2 float64
	for _, x := range xs {
		d := x - mean
		s2 += d * d
	}
	if len(xs) > 1 {
		s2 /= (n - 1)
	}
	// t_{0.975, 29} ≈ 2.045
	ci95 = 2.045 * math.Sqrt(s2/n)
	return mean, ci95
}

func percentile95(xs []float64) float64 {
	cp := make([]float64, len(xs))
	copy(cp, xs)
	sort.Float64s(cp)
	idx := int(math.Ceil(0.95*float64(len(cp)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

func main() {
	const (
		numBlocks    = 2000
		logsPerBlock = 10
		numRuns      = 30
		numScenarios = 100
	)

	if err := os.MkdirAll("data", 0o755); err != nil {
		panic(err)
	}
	if err := os.MkdirAll("results", 0o755); err != nil {
		panic(err)
	}

	rng := rand.New(rand.NewPCG(42, 2026))
	chain := generateChain(numBlocks, logsPerBlock, rng)
	xorCache := make([][32]byte, numBlocks)
	for i := range chain {
		xorCache[i] = computeXORChecksum(chain[i].Logs)
	}

	// Save synthetic blocks dataset (JSONL)
	bf, err := os.Create(filepath.Join("data", "blocks.jsonl"))
	if err != nil {
		panic(err)
	}
	enc := json.NewEncoder(bf)
	for _, b := range chain {
		if err := enc.Encode(b); err != nil {
			panic(err)
		}
	}
	bf.Close()

	// Build controlled tampering scenarios
	scenarios := make([]TamperScenario, numScenarios)
	for i := 0; i < numScenarios; i++ {
		var t string
		switch {
		case i < 34:
			t = "header_break"
		case i < 67:
			t = "payload_tamper"
		default:
			t = "log_drop"
		}
		scenarios[i] = TamperScenario{
			ID:         i + 1,
			Type:       t,
			BlockIndex: 1 + rng.IntN(numBlocks-2),
		}
	}

	sf, err := os.Create(filepath.Join("data", "tamper_scenarios.jsonl"))
	if err != nil {
		panic(err)
	}
	senc := json.NewEncoder(sf)
	for _, s := range scenarios {
		if err := senc.Encode(s); err != nil {
			panic(err)
		}
	}
	sf.Close()

	// 1. Run detection experiment
	modeNames := []string{
		"none",
		"header_only",
		"header_xor",
		"header_merkle",
	}

	detFile, err := os.Create(filepath.Join("results", "detection.csv"))
	if err != nil {
		panic(err)
	}
	dw := csv.NewWriter(detFile)
	dw.Write([]string{"mode", "header_break_pct", "payload_tamper_pct", "log_drop_pct", "total_detected_pct"})

	for mode := 0; mode < 4; mode++ {
		counts := map[string]int{"header_break": 0, "payload_tamper": 0, "log_drop": 0}
		totals := map[string]int{"header_break": 0, "payload_tamper": 0, "log_drop": 0}
		for _, sc := range scenarios {
			prev := chain[sc.BlockIndex-1]
			cur := chain[sc.BlockIndex]
			logsCopy := make([]EventLog, len(cur.Logs))
			copy(logsCopy, cur.Logs)
			cur.Logs = logsCopy
			switch sc.Type {
			case "header_break":
				cur.ParentHash = hex.EncodeToString(make([]byte, 32))
			case "payload_tamper":
				cur.Logs[0].Payload = "TAMPERED_PAYLOAD"
			case "log_drop":
				cur.Logs = cur.Logs[:len(cur.Logs)-1]
			}
			totals[sc.Type]++
			if !verifyBlock(mode, prev, cur, xorCache[sc.BlockIndex]) {
				counts[sc.Type]++
			}
		}
		hb := 100.0 * float64(counts["header_break"]) / float64(totals["header_break"])
		pt := 100.0 * float64(counts["payload_tamper"]) / float64(totals["payload_tamper"])
		ld := 100.0 * float64(counts["log_drop"]) / float64(totals["log_drop"])
		tot := 100.0 * float64(counts["header_break"]+counts["payload_tamper"]+counts["log_drop"]) / float64(numScenarios)
		dw.Write([]string{
			modeNames[mode],
			fmt.Sprintf("%.1f", hb),
			fmt.Sprintf("%.1f", pt),
			fmt.Sprintf("%.1f", ld),
			fmt.Sprintf("%.1f", tot),
		})
	}
	dw.Flush()
	detFile.Close()

	// 2. Run overhead benchmark (30 runs per mode)
	ovFile, err := os.Create(filepath.Join("results", "overhead.csv"))
	if err != nil {
		panic(err)
	}
	ow := csv.NewWriter(ovFile)
	ow.Write([]string{"mode", "blocks_per_sec_mean", "blocks_per_sec_ci95", "latency_us_mean", "latency_us_p95", "overhead_pct"})

	var baseLat float64
	for mode := 0; mode < 4; mode++ {
		throughputs := make([]float64, numRuns)
		latencies := make([]float64, numRuns)
		for r := 0; r < numRuns; r++ {
			start := time.Now()
			// Also simulate basic in-memory indexing work (storing block hash & log count)
			sink := 0
			for i := 1; i < numBlocks; i++ {
				if verifyBlock(mode, chain[i-1], chain[i], xorCache[i]) {
					sink += len(chain[i].Logs)
				}
			}
			elapsed := time.Since(start)
			if sink == 0 {
				panic("unexpected sink=0")
			}
			sec := elapsed.Seconds()
			throughputs[r] = float64(numBlocks-1) / sec
			latencies[r] = float64(elapsed.Microseconds()) / float64(numBlocks-1)
		}
		tpMean, tpCI := meanAndCI(throughputs)
		latMean, _ := meanAndCI(latencies)
		latP95 := percentile95(latencies)
		if mode == 0 {
			baseLat = latMean
		}
		overhead := 0.0
		if baseLat > 0 {
			overhead = 100.0 * (latMean - baseLat) / baseLat
		}
		ow.Write([]string{
			modeNames[mode],
			fmt.Sprintf("%.1f", tpMean),
			fmt.Sprintf("%.1f", tpCI),
			fmt.Sprintf("%.2f", latMean),
			fmt.Sprintf("%.2f", latP95),
			fmt.Sprintf("%.1f", overhead),
		})
	}
	ow.Flush()
	ovFile.Close()

	fmt.Println("Saved data/blocks.jsonl (" + strconv.Itoa(numBlocks) + " blocks), data/tamper_scenarios.jsonl (" + strconv.Itoa(numScenarios) + " scenarios), results/detection.csv, results/overhead.csv")
}
