// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package clade_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stratum42/cladedb/pkg/clade"
	"github.com/stratum42/cladedb/pkg/dli"
)

func TestAssignRecordParity(t *testing.T) {
	type EmbeddedMeta struct {
		Region string
		Shared string
	}
	type NestedSrc struct {
		Code   string
		Amount dli.Dec128
		Extra  int
	}
	type NestedDst struct {
		Code   string
		Amount dli.Dec128
	}
	type CustomID string

	type SourceRec struct {
		EmbeddedMeta
		ID        string `billet:"record_id"`
		Name      string
		Secret    string `billet:"-"`
		Nested    NestedSrc
		Custom    string
		UnusedInt int64
	}
	type TargetRec struct {
		Region string
		Shared string
		RecID  string `billet:"record_id"`
		Name   string
		Secret string
		Nested NestedDst
		Custom CustomID
		OnlyIn int
	}

	src := SourceRec{
		EmbeddedMeta: EmbeddedMeta{Region: "US-EAST", Shared: "S1"},
		ID:           "REC-42",
		Name:         "Jane Doe",
		Secret:       "DO-NOT-COPY",
		Nested:       NestedSrc{Code: "UA100", Amount: dli.MustParseDec128("450.25"), Extra: 99},
		Custom:       "not-assignable-named",
		UnusedInt:    777,
	}
	var dst TargetRec
	dst.Secret = "KEEP"
	dst.OnlyIn = 123

	// Second call exercises cached plan path.
	n := clade.AssignRecord(&dst, &src)
	if n != 6 {
		t.Fatalf("AssignRecord copied %d fields, want 6 (Region, Shared, record_id, Name, Nested.Code, Nested.Amount)", n)
	}
	if dst.Region != "US-EAST" || dst.Shared != "S1" || dst.RecID != "REC-42" || dst.Name != "Jane Doe" {
		t.Fatalf("flat/embedded/tagged AssignRecord mismatch: %+v", dst)
	}
	if dst.Secret != "KEEP" {
		t.Fatalf("billet:\"-\" field should not be copied, got %q", dst.Secret)
	}
	if dst.Nested.Code != "UA100" || dst.Nested.Amount.Cmp(dli.MustParseDec128("450.25")) != 0 {
		t.Fatalf("nested AssignRecord mismatch: %+v", dst.Nested)
	}
	if dst.Custom != "" || dst.OnlyIn != 123 {
		t.Fatalf("unexpected mutation of non-assignable/unmatched fields: %+v", dst)
	}

	// Repeat call on cached plan.
	var dst2 TargetRec
	if n2 := clade.AssignRecord(&dst2, &src); n2 != 6 || dst2.Nested.Amount.String() != "450.25" {
		t.Fatalf("cached AssignRecord mismatch: n=%d dst2=%+v", n2, dst2)
	}

	// Nil pointer must panic on both billet and stock Go.
	func() {
		defer func() {
			if recover() == nil {
				t.Fatalf("expected panic on nil dst in AssignRecord")
			}
		}()
		var nilDst *TargetRec
		clade.AssignRecord(nilDst, &src)
	}()
}

const liveCompatDDL = `
SPACE db_compat TYPE dbspace PAGE 16K LOGGED SIZE 8M;
SPACE sb_compat TYPE sbspace PAGE 16K LOGGED DEDUP ON SIZE 8M;

TREE FLIGHT ORG hidam IN db_compat {
  SEGMENT LEG KEY (flight_key) UNIQUE {
    flight_key FIXED(12) NOT NULL;
    flight_code PIC('AA9999') NOT NULL;
    base_fare DEC128 NOT NULL;
    seat_map BITFIELD(16) NOT NULL;
  }
};

TREE BOOKING ORG hdam IN db_compat RANDOMIZER fnv1a {
  SEGMENT PNR KEY (locator) UNIQUE {
    locator FIXED(6) NOT NULL;
    total_fare DEC128 NOT NULL;
    flags BITFIELD(10) NOT NULL;
    eticket SBLOB IN sb_compat;
  }
  SEGMENT COUPON PARENT PNR KEY (seq) UNIQUE {
    seq INT64 NOT NULL;
    flight_key FIXED(12) NOT NULL;
    fare_part DEC128 NOT NULL;
    LINK to_flight TO FLIGHT.LEG BY (flight_key) BIDIRECTIONAL ON DELETE RESTRICT;
  }
};

VIEW v_flight ON FLIGHT ISOLATION committed_read HOLD_TTL 5s {
  SENSEG LEG PROCOPT (G,I,R,D);
};

VIEW v_booking ON BOOKING ISOLATION repeatable_read HOLD_TTL 5s {
  SENSEG PNR PROCOPT (G,I,R,D);
  SENSEG COUPON PARENT PNR PROCOPT (G,I,R,D) FOLLOW LINK to_flight;
  SENSEG FLIGHT.LEG PARENT COUPON PROCOPT (G);
};
`

// TestLiveBilletCladedInterop verifies end-to-end live QUIC (ALPN cladedb-dli/1)
// wire interoperability between a stock-Go client and a live billet claded
// server. Set CLADE_LIVE_ADDR (host:port) to target a running claded, or
// CLADE_CLADED_BIN (/path/to/claded) to spawn an ephemeral claded automatically.
func TestLiveBilletCladedInterop(t *testing.T) {
	addr := strings.TrimSpace(os.Getenv("CLADE_LIVE_ADDR"))
	cladedBin := strings.TrimSpace(os.Getenv("CLADE_CLADED_BIN"))
	if addr == "" && cladedBin == "" {
		t.Skip("set CLADE_CLADED_BIN or CLADE_LIVE_ADDR to run live billet claded interop test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if addr == "" {
		var stopSrv func()
		addr, stopSrv = spawnLiveCladed(t, cladedBin)
		defer stopSrv()
	}

	cli, err := clade.Dial(ctx, addr,
		clade.WithInsecureDevTLS(),
		clade.WithClientName("stock-go-compat", runtime.Version()),
		clade.WithPoolSize(2),
	)
	if err != nil {
		t.Fatalf("Dial live claded (%s): %v", addr, err)
	}
	defer func() { _ = cli.Close() }()

	// 1. Stat over Control Stream 0.
	statBytes, err := cli.Stat(ctx, "-u")
	if err != nil || len(statBytes) == 0 {
		t.Fatalf("Stat(-u) failed: len=%d err=%v", len(statBytes), err)
	}

	// 2. Apply DDL over Control Stream 0 (including PIC, DEC128, BITFIELD, SBLOB, LINK).
	summary, err := cli.ApplyDDL(ctx, liveCompatDDL)
	if err != nil {
		t.Fatalf("ApplyDDL: %v", err)
	}
	if !strings.Contains(summary, "FLIGHT") || !strings.Contains(summary, "BOOKING") {
		t.Fatalf("unexpected ApplyDDL summary: %q", summary)
	}

	// 3. Insert FLIGHT.LEG with PIC + DEC128 + BITFIELD.
	seatBits, err := dli.ParseBitString("1011001110101001")
	if err != nil {
		t.Fatal(err)
	}
	legFare := dli.MustParseDec128("489.75")

	fltPCB, err := cli.OpenPCB(ctx, "v_flight")
	if err != nil {
		t.Fatalf("OpenPCB v_flight: %v", err)
	}
	legResp, err := fltPCB.Insert(ctx, "LEG", map[string]any{
		"flight_key":  "UA0100202611",
		"flight_code": "UA0100",
		"base_fare":   legFare,
		"seat_map":    seatBits,
	})
	if err != nil || !legResp.Status.OK() {
		t.Fatalf("ISRT LEG: resp=%+v err=%v", legResp, err)
	}
	if r, err := fltPCB.Sync(ctx); err != nil || !r.Status.OK() {
		t.Fatalf("SYNC v_flight: resp=%+v err=%v", r, err)
	}
	if err := fltPCB.Close(ctx); err != nil {
		t.Fatalf("Close v_flight: %v", err)
	}

	// 4. Open BOOKING PCB: write SBLOB, ISRT *D path with DEC128 + BITFIELD + SBLOB + LINK.
	bkPCB, err := cli.OpenPCB(ctx, "v_booking")
	if err != nil {
		t.Fatalf("OpenPCB v_booking: %v", err)
	}
	defer func() { _ = bkPCB.Close(ctx) }()
	bkPCB.WithTrace(true)

	eticketPayload := []byte("CLADEDB-ETICKET-STOCK-GO-TO-BILLET-INTEROP-PROOF")
	loH, err := bkPCB.LOOpen(ctx, "sb_compat", 0, eticketPayload)
	if err != nil {
		t.Fatalf("LOOpen: %v", err)
	}

	pnrFlags, err := dli.ParseBitString("1011001110")
	if err != nil {
		t.Fatal(err)
	}
	pnrTotal := dli.MustParseDec128("979.50")
	couponFare := dli.MustParseDec128("489.75")

	insResp, err := bkPCB.InsertPath(ctx, []dli.SegmentData{
		{
			Segment: "PNR",
			Fields: map[string]any{
				"locator":    "CL1234",
				"total_fare": pnrTotal,
				"flags":      pnrFlags,
				"eticket":    loH,
			},
		},
		{
			Segment: "COUPON",
			Fields: map[string]any{
				"seq":        int64(1),
				"flight_key": "UA0100202611",
				"fare_part":  couponFare,
			},
		},
	}, clade.SSA("PNR").PathCall(), clade.SSA("COUPON"))
	if err != nil || !insResp.Status.OK() || len(insResp.Path) != 2 {
		t.Fatalf("InsertPath PNR->COUPON: resp=%+v err=%v", insResp, err)
	}
	// Insert a second coupon so ANALYZE SUM tests exact multi-row DEC128 aggregation.
	c2Resp, err := bkPCB.Insert(ctx, "COUPON", map[string]any{
		"seq":        int64(2),
		"flight_key": "UA0100202611",
		"fare_part":  dli.MustParseDec128("489.75"),
	}, clade.SSA("PNR").Eq("locator", "CL1234"))
	if err != nil || !c2Resp.Status.OK() {
		t.Fatalf("ISRT COUPON 2: resp=%+v err=%v", c2Resp, err)
	}
	if r, err := bkPCB.Sync(ctx); err != nil || !r.Status.OK() {
		t.Fatalf("SYNC v_booking: resp=%+v err=%v", r, err)
	}

	// 5. *D Path Call GU following cross-tree LINK PNR -> COUPON -> FLIGHT.LEG!
	guResp, err := bkPCB.GetUnique(ctx,
		clade.SSA("PNR").PathCall().Eq("locator", "CL1234"),
		clade.SSA("COUPON").PathCall().Eq("seq", int64(1)),
		clade.SSA("LEG"),
	)
	if err != nil || !guResp.Status.OK() || len(guResp.Path) != 3 {
		t.Fatalf("*D Path Call GU with FOLLOW LINK: resp=%+v err=%v", guResp, err)
	}

	type PNRRow struct {
		Locator   string        `cladedb:"locator"`
		TotalFare dli.Dec128    `cladedb:"total_fare"`
		Flags     dli.BitString `cladedb:"flags"`
		ETicket   dli.LOHandle  `cladedb:"eticket"`
	}
	type LegRow struct {
		FlightKey  string        `cladedb:"flight_key"`
		FlightCode string        `cladedb:"flight_code"`
		BaseFare   dli.Dec128    `cladedb:"base_fare"`
		SeatMap    dli.BitString `cladedb:"seat_map"`
	}
	type PNRSummary struct {
		Locator   string
		TotalFare dli.Dec128
	}

	var gotPNR PNRRow
	if err := clade.BindPath(&gotPNR, guResp.Path, "PNR"); err != nil {
		t.Fatalf("BindPath(PNR): %v", err)
	}
	if gotPNR.Locator != "CL1234" {
		t.Fatalf("PNR locator = %q, want CL1234", gotPNR.Locator)
	}
	if dli.Dec128ToBID128Bytes(gotPNR.TotalFare) != dli.Dec128ToBID128Bytes(pnrTotal) {
		t.Fatalf("PNR total_fare BID128 mismatch: got=%x want=%x",
			dli.Dec128ToBID128Bytes(gotPNR.TotalFare), dli.Dec128ToBID128Bytes(pnrTotal))
	}
	if !gotPNR.Flags.Equal(pnrFlags) || !bytes.Equal(gotPNR.Flags.Bytes(), pnrFlags.Bytes()) {
		t.Fatalf("PNR flags BitString mismatch: got=%s (%x) want=%s (%x)",
			gotPNR.Flags, gotPNR.Flags.Bytes(), pnrFlags, pnrFlags.Bytes())
	}
	if gotPNR.ETicket != loH {
		t.Fatalf("PNR eticket LOHandle mismatch: got=%+v want=%+v", gotPNR.ETicket, loH)
	}

	var gotLeg LegRow
	if err := clade.BindPath(&gotLeg, guResp.Path, "LEG"); err != nil {
		t.Fatalf("BindPath(LEG): %v", err)
	}
	if gotLeg.FlightKey != "UA0100202611" || gotLeg.FlightCode != "UA0100" {
		t.Fatalf("LINK target LEG mismatch: %+v", gotLeg)
	}
	if dli.Dec128ToBID128Bytes(gotLeg.BaseFare) != dli.Dec128ToBID128Bytes(legFare) {
		t.Fatalf("LEG base_fare BID128 mismatch")
	}
	if !gotLeg.SeatMap.Equal(seatBits) {
		t.Fatalf("LEG seat_map mismatch: got=%s want=%s", gotLeg.SeatMap, seatBits)
	}

	// Verify AssignRecord projection on live bound struct.
	var summaryRow PNRSummary
	if copied := clade.AssignRecord(&summaryRow, &gotPNR); copied != 2 || summaryRow.Locator != "CL1234" || summaryRow.TotalFare.Cmp(pnrTotal) != 0 {
		t.Fatalf("AssignRecord on live PNRRow mismatch: copied=%d summary=%+v", copied, summaryRow)
	}

	// Verify SBLOB LORead round-trip.
	readBack, err := bkPCB.LORead(ctx, gotPNR.ETicket, 0, len(eticketPayload))
	if err != nil || !bytes.Equal(readBack, eticketPayload) {
		t.Fatalf("LORead mismatch: got=%q err=%v", string(readBack), err)
	}

	// 6. ANALYZE SUM on COUPON.fare_part with VerifyParity=true (489.75 + 489.75 = 979.50).
	anResp, err := bkPCB.Analyze(ctx, &dli.AnalyzeRequest{
		Op:           dli.OpSum,
		Segment:      "COUPON",
		Field:        "fare_part",
		VerifyParity: true,
	})
	if err != nil || !anResp.Status.OK() {
		t.Fatalf("Analyze SUM COUPON.fare_part: resp=%+v err=%v", anResp, err)
	}
	if anResp.Count != 2 || anResp.SumDec128.Cmp(pnrTotal) != 0 || !anResp.ParityVerified {
		t.Fatalf("Analyze result mismatch: count=%d sum=%s parity=%v backend=%s",
			anResp.Count, anResp.SumDec128, anResp.ParityVerified, anResp.Backend)
	}

	t.Logf("LIVE CROSS-TOOLCHAIN PROOF OK: client=%s -> billet claded (%s) | path=3 segs | BID128=%s | BITFIELD=%s | SBLOB=%dB | ANALYZE count=%d sum=%s backend=%s parity=%v",
		runtime.Version(), addr, gotPNR.TotalFare, gotPNR.Flags, len(readBack), anResp.Count, anResp.SumDec128, anResp.Backend, anResp.ParityVerified)
}

func spawnLiveCladed(t *testing.T, bin string) (string, func()) {
	t.Helper()
	dataDir := t.TempDir()
	cmd := exec.Command(bin,
		"--data-dir", dataDir,
		"--listen", "127.0.0.1:0",
		"--bufpool-mb", "16",
		"--checkpoint-sec", "0",
		"--insecure-dev-tls=true",
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		t.Fatalf("start claded %s: %v", bin, err)
	}

	addrCh := make(chan string, 1)
	var outMu sync.Mutex
	var outLog bytes.Buffer
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			outMu.Lock()
			outLog.WriteString(line)
			outLog.WriteByte('\n')
			outMu.Unlock()
			if idx := strings.Index(line, "Listen (QUIC):"); idx >= 0 {
				rest := strings.TrimSpace(line[idx+len("Listen (QUIC):"):])
				fields := strings.Fields(rest)
				if len(fields) > 0 {
					select {
					case addrCh <- fields[0]:
					default:
					}
				}
			}
		}
		_, _ = io.Copy(io.Discard, stdout)
	}()

	stop := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		}
	}

	select {
	case addr := <-addrCh:
		return addr, stop
	case <-time.After(15 * time.Second):
		stop()
		outMu.Lock()
		so := outLog.String()
		outMu.Unlock()
		t.Fatalf("timed out waiting for claded Listen address\nstdout:\n%s\nstderr:\n%s", so, stderrBuf.String())
		return "", nil
	}
}

func init() {
	_ = fmt.Sprintf // keep fmt available if diagnostics needed
}
