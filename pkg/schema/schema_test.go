// Copyright 2026 The CladeDB Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package schema_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stratum42/cladedb/pkg/schema"
)

const aeroBookDDL = `
-- Storage spaces for AeroBook reservation & inventory cluster
SPACE db_main TYPE dbspace PAGE 16K LOGGED SIZE 4G;
SPACE sb_docs TYPE sbspace PAGE 64K LOGGED DEDUP ON SIZE 16G;
SPACE plog_01 TYPE plog PAGE 8K LOGGED SIZE 1G;
SPACE llog_01 TYPE llog PAGE 8K LOGGED SIZE 2G;
SPACE tmp_sort TYPE temp PAGE 16K NOLOG SIZE 512M;

-- Registered Extensions
BLADE hnsw_vec PATH '/opt/cladedb/blades/hnsw_vec.so' MODE native KIND index;
BLADE flight_rand PATH '/opt/cladedb/blades/flight_rand' MODE process KIND randomizer;
BLADE iata_codec PATH '/opt/cladedb/blades/iata_codec.so' MODE native KIND codec;

/* High-throughput DEDB for flight inventory with DDEP cabins and SDEP event log */
TREE FlightInventory ORG dedb IN db_main AREAS 8 RANDOMIZER flight_rand {
	SEGMENT FlightLeg KEY(flight_key) UNIQUE {
		flight_key   FIXED(12) NOT NULL;
		flight_code  PIC('AA9999') NOT NULL;
		dep_date     PIC('99/99/9999') NOT NULL;
		base_fare    DEC128 NOT NULL DEFAULT 0.00;
		load_factor  FLOAT64 DEFAULT 0.0;
		capacity     INT64 NOT NULL DEFAULT 180;
		sold_seats   UINT64 NOT NULL DEFAULT 0;
		seat_map     BITFIELD(256) NOT NULL;
		active       BOOL NOT NULL DEFAULT TRUE;
		dep_ts       TIMESTAMP NOT NULL;
		leg_uuid     UUID NOT NULL;
		origin       FIXED(3) NOT NULL;
		dest         FIXED(3) NOT NULL;
		notes        VARCHAR(128);
	}

	SEGMENT CabinBucket PARENT FlightLeg KEY(cabin_code) UNIQUE STORAGE ddep {
		cabin_code   FIXED(1) NOT NULL;
		fare_class   VARCHAR(16) NOT NULL;
		avail        INT64 NOT NULL DEFAULT 0;
		price        DEC128 NOT NULL DEFAULT 99.99;
	}

	SEGMENT SeatEvent PARENT FlightLeg STORAGE sdep {
		event_ts     TIMESTAMP NOT NULL;
		delta        INT64 NOT NULL;
		channel      VARCHAR(16) NOT NULL;
	}

	INDEX idx_route ON FlightLeg(origin, dest, dep_ts) USING btree;
	INDEX idx_cabin_price ON CabinBucket(cabin_code, price) TARGET FlightLeg USING btree;
}

-- HDAM tree for Passenger Name Records with SBLOB e-tickets and bidirectional LINK
TREE PNR ORG hdam IN db_main RANDOMIZER fnv1a {
	SEGMENT Booking KEY(locator) UNIQUE {
		locator      FIXED(6) NOT NULL;
		created_ts   TIMESTAMP NOT NULL;
		total_fare   DEC128 NOT NULL DEFAULT 0.00;
		currency     FIXED(3) NOT NULL DEFAULT 'USD';
		status       VARCHAR(16) NOT NULL DEFAULT 'CONFIRMED';
		eticket_pdf  SBLOB IN sb_docs;
		embedding    VARBYTES(64);
	}

	SEGMENT Passenger PARENT Booking KEY(pax_seq) UNIQUE {
		pax_seq      INT64 NOT NULL;
		full_name    VARCHAR(96) NOT NULL;
		fqtv_num     PIC('AA999999');
		checked_in   BOOL NOT NULL DEFAULT FALSE;
	}

	SEGMENT SegmentBooking PARENT Booking KEY(seg_seq) UNIQUE {
		seg_seq      INT64 NOT NULL;
		flight_key   FIXED(12) NOT NULL;
		cabin_code   FIXED(1) NOT NULL;
		seat_num     VARCHAR(4);
		LINK to_flight TO FlightInventory.FlightLeg BY(flight_key) BIDIRECTIONAL ON DELETE RESTRICT;
	}

	INDEX idx_pax_name ON Passenger(full_name) TARGET Booking USING btree;
	INDEX idx_pnr_embed ON Booking(embedding) USING blade("hnsw_vec");
}

-- HIDAM tree for disruption management linking to PNR
TREE DisruptionHub ORG hidam IN db_main {
	SEGMENT IrropsCase KEY(case_id) UNIQUE {
		case_id      UUID NOT NULL;
		flight_key   FIXED(12) NOT NULL;
		reason       VARCHAR(64) NOT NULL;
		opened_ts    TIMESTAMP NOT NULL;
		LINK affected_flight TO FlightInventory.FlightLeg BY(flight_key) UNIDIRECTIONAL ON DELETE RESTRICT;
	}

	SEGMENT RebookProposal PARENT IrropsCase KEY(prop_seq) NONUNIQUE {
		prop_seq     INT64 NOT NULL;
		locator      FIXED(6) NOT NULL;
		score        FLOAT64 NOT NULL DEFAULT 0.0;
		LINK target_pnr TO PNR.Booking BY(locator) UNIDIRECTIONAL ON DELETE CASCADE;
	}

	INDEX idx_irrops_flight ON IrropsCase(flight_key) USING hash;
}

-- Program Views (PCBs)
VIEW AgentBookingView ON PNR ISOLATION repeatable_read HOLD_TTL 30s {
	SENSEG Booking PROCOPT(G,I,R,D);
	SENSEG Passenger PROCOPT(G,I,R) FIELDS(pax_seq, full_name, checked_in);
	SENSEG SegmentBooking PROCOPT(G,I,R,D) FOLLOW LINK to_flight;
	SENSEG FlightLeg PROCOPT(G) FIELDS(flight_key, base_fare, origin, dest);
}

VIEW InventoryAnalyticsView ON FlightInventory ISOLATION snapshot HOLD_TTL 500ms {
	SENSEG FlightLeg PROCOPT(G);
	SENSEG CabinBucket PROCOPT(G);
	SENSEG SeatEvent PROCOPT(G);
}

-- Online non-breaking schema evolutions (all three ADD FIELD forms + ADD SEGMENT + ADD INDEX)
ALTER TREE PNR ADD FIELD Passenger.loyalty_tier VARCHAR(16) NOT NULL DEFAULT 'NONE';
ALTER TREE PNR ADD FIELD Booking booking_channel VARCHAR(16) DEFAULT 'DIRECT';
ALTER TREE PNR ADD FIELD meal_pref VARCHAR(16) TO Passenger;
ALTER TREE PNR ADD SEGMENT SpecialService PARENT Passenger KEY(ssr_code) NONUNIQUE {
	ssr_code FIXED(4) NOT NULL;
	details  VARCHAR(64);
};
ALTER TREE PNR ADD INDEX idx_booking_status ON Booking(status) USING hash;
`

func TestParseAndValidateAeroBookDDL(t *testing.T) {
	script, err := schema.ParseAndValidate(aeroBookDDL)
	if err != nil {
		t.Fatalf("ParseAndValidate(AeroBook) failed: %v", err)
	}
	if len(script.Stmts) != 18 {
		t.Fatalf("got %d statements, want 18", len(script.Stmts))
	}

	st, err := schema.ValidateAgainst(script, nil)
	if err != nil {
		t.Fatalf("ValidateAgainst failed: %v", err)
	}

	// Verify spaces
	if sp := st.Spaces["sb_docs"]; sp == nil || sp.Type != schema.SpaceSB || sp.PageSize != 65536 || !sp.Dedup || !sp.Logged {
		t.Fatalf("sb_docs space mismatch: %+v", sp)
	}
	if sp := st.Spaces["tmp_sort"]; sp == nil || sp.Logged {
		t.Fatalf("tmp_sort should be NOLOG: %+v", sp)
	}

	// Verify FlightInventory DEDB
	fi := st.Trees["FlightInventory"]
	if fi == nil || fi.Org != schema.OrgDEDB || fi.Areas != 8 || fi.Randomizer != "flight_rand" {
		t.Fatalf("FlightInventory mismatch: %+v", fi)
	}
	if sdep := fi.SegmentByName("SeatEvent"); sdep == nil || !sdep.IsSDEP() {
		t.Fatalf("SeatEvent should be SDEP: %+v", sdep)
	}

	// Verify PNR evolved by ALTER TREE
	pnr := st.Trees["PNR"]
	if pnr == nil || len(pnr.Segments) != 4 || len(pnr.Indexes) != 3 {
		t.Fatalf("PNR post-ALTER mismatch: segs=%d idx=%d", len(pnr.Segments), len(pnr.Indexes))
	}
	pax := pnr.SegmentByName("Passenger")
	if pax.FieldByName("loyalty_tier") == nil || pax.FieldByName("meal_pref") == nil {
		t.Fatalf("Passenger missing ALTER ADD FIELD columns")
	}
	if pnr.SegmentByName("Booking").FieldByName("booking_channel") == nil {
		t.Fatalf("Booking missing booking_channel")
	}
	if pnr.SegmentByName("SpecialService") == nil {
		t.Fatalf("PNR missing SpecialService added segment")
	}
	if pnr.IndexByName("idx_booking_status") == nil {
		t.Fatalf("PNR missing idx_booking_status")
	}

	// Verify VIEWs
	v := st.Views["AgentBookingView"]
	if v == nil || v.Isolation != schema.IsoRepeatableRead || v.HoldTTL != 30*time.Second || len(v.SenSegs) != 4 {
		t.Fatalf("AgentBookingView mismatch: %+v", v)
	}
	if !v.SenSegByName("Booking").ProcOpt.Has(schema.ProcAll) {
		t.Fatalf("Booking SENSEG should allow G,I,R,D")
	}
	if v.SenSegByName("FlightLeg").ProcOpt != schema.ProcGet {
		t.Fatalf("FlightLeg SENSEG should be G-only")
	}
}

func TestValidationRejections(t *testing.T) {
	baseSpaces := `
		SPACE db1 TYPE dbspace PAGE 8K LOGGED SIZE 1G;
		SPACE sb1 TYPE sbspace PAGE 64K LOGGED DEDUP ON SIZE 2G;
	`

	cases := []struct {
		name    string
		ddl     string
		wantSub string
	}{
		{
			name:    "invalid_pic_pattern",
			ddl:     baseSpaces + `TREE T ORG hdam IN db1 { SEGMENT R KEY(id) { id INT64; bad PIC('9Z'); } }`,
			wantSub: "invalid PIC",
		},
		{
			name:    "cycle_in_segments",
			ddl:     baseSpaces + `TREE T ORG hdam IN db1 { SEGMENT R KEY(id) { id INT64; } SEGMENT A PARENT B { x INT64; } SEGMENT B PARENT A { y INT64; } }`,
			wantSub: "cycle",
		},
		{
			name:    "multiple_roots",
			ddl:     baseSpaces + `TREE T ORG hdam IN db1 { SEGMENT R1 KEY(id) { id INT64; } SEGMENT R2 KEY(id) { id INT64; } }`,
			wantSub: "multiple root",
		},
		{
			name:    "sdep_in_hdam",
			ddl:     baseSpaces + `TREE T ORG hdam IN db1 { SEGMENT R KEY(id) { id INT64; } SEGMENT S PARENT R STORAGE sdep { x INT64; } }`,
			wantSub: "STORAGE sdep is only allowed in ORG dedb",
		},
		{
			name:    "sdep_not_under_root",
			ddl:     baseSpaces + `TREE T ORG dedb IN db1 { SEGMENT R KEY(id) { id INT64; } SEGMENT C PARENT R { c INT64; } SEGMENT S PARENT C STORAGE sdep { x INT64; } }`,
			wantSub: "direct child of root",
		},
		{
			name:    "sdep_not_leaf",
			ddl:     baseSpaces + `TREE T ORG dedb IN db1 { SEGMENT R KEY(id) { id INT64; } SEGMENT S PARENT R STORAGE sdep { x INT64; } SEGMENT Sub PARENT S { y INT64; } }`,
			wantSub: "leaf segment",
		},
		{
			name:    "dedup_on_dbspace",
			ddl:     `SPACE bad TYPE dbspace DEDUP ON;`,
			wantSub: "DEDUP ON is only supported for sbspace",
		},
		{
			name:    "sblob_in_dbspace",
			ddl:     baseSpaces + `TREE T ORG hdam IN db1 { SEGMENT R KEY(id) { id INT64; doc SBLOB IN db1; } }`,
			wantSub: "must be type sbspace",
		},
		{
			name:    "bad_link_target",
			ddl:     baseSpaces + `TREE T ORG hdam IN db1 { SEGMENT R KEY(id) { id INT64; LINK l TO Missing.Seg BY(id); } }`,
			wantSub: "unknown target TREE",
		},
		{
			name:    "index_target_not_ancestor",
			ddl:     baseSpaces + `TREE T ORG hdam IN db1 { SEGMENT R KEY(id) { id INT64; } SEGMENT A PARENT R { a INT64; } SEGMENT B PARENT R { b INT64; } INDEX i ON A(a) TARGET B USING btree; }`,
			wantSub: "ancestor",
		},
		{
			name:    "view_missing_parent_senseg",
			ddl:     baseSpaces + `TREE T ORG hdam IN db1 { SEGMENT R KEY(id) { id INT64; } SEGMENT A PARENT R { a INT64; } SEGMENT B PARENT A { b INT64; } } VIEW V ON T { SENSEG R PROCOPT(G); SENSEG B PROCOPT(G); }`,
			wantSub: "without sensitizing its parent",
		},
		{
			name:    "alter_not_null_without_default",
			ddl:     baseSpaces + `TREE T ORG hdam IN db1 { SEGMENT R KEY(id) { id INT64; } } ALTER TREE T ADD FIELD R.req INT64 NOT NULL;`,
			wantSub: "requires a non-NULL DEFAULT",
		},
		{
			name:    "alter_segment_under_sdep",
			ddl:     baseSpaces + `TREE T ORG dedb IN db1 { SEGMENT R KEY(id) { id INT64; } SEGMENT S PARENT R STORAGE sdep { x INT64; } } ALTER TREE T ADD SEGMENT BadChild PARENT S { y INT64; };`,
			wantSub: "under SDEP leaf",
		},
		{
			name:    "blade_wrong_kind_for_index",
			ddl:     baseSpaces + `BLADE r PATH '/x' KIND randomizer; TREE T ORG hdam IN db1 { SEGMENT R KEY(id) { id INT64; } INDEX i ON R(id) USING blade("r"); }`,
			wantSub: "want index",
		},
		{
			name:    "randomizer_on_hidam",
			ddl:     baseSpaces + `TREE T ORG hidam IN db1 RANDOMIZER fnv1a { SEGMENT R KEY(id) { id INT64; } }`,
			wantSub: "hidam cannot specify a RANDOMIZER",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := schema.ParseAndValidate(tc.ddl)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}
