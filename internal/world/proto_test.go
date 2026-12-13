// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"math"
	"reflect"
	"strings"
	"testing"
)

// protoKinds covers every Go kind the reflective codec supports.
type protoKinds struct {
	U32     uint32            `pb:"1"`
	U64     uint64            `pb:"2"`
	I32     int32             `pb:"3"`
	I64     int64             `pb:"4"`
	Flag    bool              `pb:"5"`
	Real    float32           `pb:"6"`
	Text    string            `pb:"7"`
	Raw     []byte            `pb:"8"`
	List    []uint32          `pb:"9"`
	Sub     DateTime          `pb:"10"`
	Subs    []BossMissionInfo `pb:"11"`
	Unknown []Field
}

func TestProtoWriterPrimitives(t *testing.T) {
	for _, test := range []struct {
		name  string
		write func(w *ProtoWriter)
		want  []byte
	}{
		{"varint", func(w *ProtoWriter) { w.Varint(1, 150) }, []byte{0x08, 0x96, 0x01}},
		{"zero varint", func(w *ProtoWriter) { w.Varint(1, 0) }, []byte{0x08, 0x00}},
		{"max varint", func(w *ProtoWriter) { w.Varint(1, math.MaxUint64) }, []byte{0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}},
		{"two-byte tag", func(w *ProtoWriter) { w.Varint(16, 1) }, []byte{0x80, 0x01, 0x01}},
		{"int32", func(w *ProtoWriter) { w.Int32(2, 5) }, []byte{0x10, 0x05}},
		{"negative int32", func(w *ProtoWriter) { w.Int32(2, -1) }, []byte{0x10, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}},
		{"negative int64", func(w *ProtoWriter) { w.Int64(2, -1) }, []byte{0x10, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}},
		{"sint32 -1", func(w *ProtoWriter) { w.SInt32(3, -1) }, []byte{0x18, 0x01}},
		{"sint32 1", func(w *ProtoWriter) { w.SInt32(3, 1) }, []byte{0x18, 0x02}},
		{"sint32 min", func(w *ProtoWriter) { w.SInt32(3, math.MinInt32) }, []byte{0x18, 0xff, 0xff, 0xff, 0xff, 0x0f}},
		{"sint64 -2", func(w *ProtoWriter) { w.SInt64(4, -2) }, []byte{0x20, 0x03}},
		{"true", func(w *ProtoWriter) { w.Bool(5, true) }, []byte{0x28, 0x01}},
		{"false", func(w *ProtoWriter) { w.Bool(5, false) }, []byte{0x28, 0x00}},
		{"fixed32", func(w *ProtoWriter) { w.Fixed32(6, 0x01020304) }, []byte{0x35, 0x04, 0x03, 0x02, 0x01}},
		{"float", func(w *ProtoWriter) { w.Float(7, 1) }, []byte{0x3d, 0x00, 0x00, 0x80, 0x3f}},
		{"fixed64", func(w *ProtoWriter) { w.Fixed64(8, 1) }, []byte{0x41, 1, 0, 0, 0, 0, 0, 0, 0}},
		{"bytes", func(w *ProtoWriter) { w.Bytes(9, []byte{0xde, 0xad}) }, []byte{0x4a, 0x02, 0xde, 0xad}},
		{"empty bytes", func(w *ProtoWriter) { w.Bytes(9, nil) }, []byte{0x4a, 0x00}},
		{"string", func(w *ProtoWriter) { w.String(10, "hi") }, []byte{0x52, 0x02, 0x68, 0x69}},
	} {
		var w ProtoWriter
		test.write(&w)
		if !bytes.Equal(w, test.want) {
			t.Errorf("%s: %x, want %x", test.name, []byte(w), test.want)
		}
		fields, e := ParseProto(w)
		if e != nil || len(fields) != 1 {
			t.Errorf("%s: parsed %d fields: %v", test.name, len(fields), e)
			continue
		}
		var again ProtoWriter
		writeField(&again, fields[0])
		if !bytes.Equal(again, test.want) {
			t.Errorf("%s: re-encoded as %x", test.name, []byte(again))
		}
	}

	if ZigZag32(1) != -1 || ZigZag32(2) != 1 || ZigZag32(0xffffffff) != math.MinInt32 || ZigZag32(0xfffffffe) != math.MaxInt32 {
		t.Error("ZigZag32")
	}
	if ZigZag64(0) != 0 || ZigZag64(3) != -2 || ZigZag64(math.MaxUint64) != math.MinInt64 {
		t.Error("ZigZag64")
	}
	var w ProtoWriter
	w.SInt64(1, math.MinInt64)
	w.SInt32(2, -77)
	w.Float(3, -2.5)
	fields, e := ParseProto(w)
	if e != nil || len(fields) != 3 {
		t.Fatal("parse", e)
	}
	if ZigZag64(fields[0].Value) != math.MinInt64 || ZigZag32(fields[1].Value) != -77 || math.Float32frombits(uint32(fields[2].Value)) != -2.5 {
		t.Errorf("signed and float values: %+v", fields)
	}
}

func TestParseProto(t *testing.T) {
	fields, e := ParseProto(nil)
	if e != nil || len(fields) != 0 {
		t.Fatal("empty message", e)
	}
	fields, e = ParseProto([]byte{0x08, 0x05, 0x12, 0x02, 'h', 'i', 0x1d, 4, 3, 2, 1, 0x21, 8, 7, 6, 5, 4, 3, 2, 1})
	want := []Field{
		{Number: 1, Wire: 0, Value: 5},
		{Number: 2, Wire: 2, Bytes: []byte("hi")},
		{Number: 3, Wire: 5, Value: 0x01020304},
		{Number: 4, Wire: 1, Value: 0x0102030405060708},
	}
	if e != nil || !reflect.DeepEqual(fields, want) {
		t.Fatalf("fields %+v: %v", fields, e)
	}

	for name, b := range map[string][]byte{
		"truncated tag":     {0x80},
		"field zero":        {0x00, 0x00},
		"missing varint":    {0x08},
		"truncated varint":  {0x08, 0x80},
		"overlong varint":   {0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01},
		"missing length":    {0x0a},
		"short bytes":       {0x0a, 0x05, 0x01},
		"huge length":       {0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01},
		"short fixed32":     {0x0d, 1, 2, 3},
		"short fixed64":     {0x09, 1, 2, 3, 4, 5, 6, 7},
		"start group":       {0x0b},
		"end group":         {0x0c},
		"reserved wire six": {0x0e},
		"oversized number":  {0x80, 0x80, 0x80, 0x80, 0x80, 0x01, 0x00},
		"too many fields":   bytes.Repeat([]byte{0x08, 0x01}, maxProtoFields+1),
	} {
		if _, e := ParseProto(b); e == nil {
			t.Errorf("%s: accepted %x", name, b)
		}
	}
}

func TestProtoStructRoundTrip(t *testing.T) {
	in := protoKinds{
		U32:  math.MaxUint32,
		U64:  math.MaxUint64,
		I32:  math.MinInt32,
		I64:  math.MinInt64,
		Flag: true,
		Real: -1.5,
		Text: "synthetic",
		Raw:  []byte{0, 1, 2},
		List: []uint32{0, 1, 300},
		Sub:  DateTime{F1: 2026, F7: 999},
		Subs: []BossMissionInfo{{F1: 1, F2: DateTime{F1: 2026}}, {F1: 2, F3: DateTime{F2: 12}}},
		Unknown: []Field{
			{Number: 99, Wire: 0, Value: 7},
			{Number: 100, Wire: 2, Bytes: []byte("x")},
			{Number: 101, Wire: 5, Value: 5},
			{Number: 102, Wire: 1, Value: 6},
		},
	}
	encoded, e := MarshalProto(in)
	if e != nil {
		t.Fatal(e)
	}
	var out protoKinds
	if e = UnmarshalProto(encoded, &out); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("round trip\n in %+v\nout %+v", in, out)
	}
	if again, e := MarshalProto(&out); e != nil || !bytes.Equal(again, encoded) {
		t.Fatal("re-encoding differs", e)
	}

	// Zero scalars are still emitted; nil bytes and empty lists are not.
	zero, e := MarshalProto(protoKinds{})
	wantZero := []byte{0x08, 0, 0x10, 0, 0x18, 0, 0x20, 0, 0x28, 0, 0x35, 0, 0, 0, 0, 0x3a, 0}
	wantZero = append(wantZero, 0x52, 14, 0x08, 0, 0x10, 0, 0x18, 0, 0x20, 0, 0x28, 0, 0x30, 0, 0x38, 0)
	if e != nil || !bytes.Equal(zero, wantZero) {
		t.Fatalf("zero message %x: %v", zero, e)
	}

	// Unmarshal resets the destination and keeps the last scalar occurrence.
	out = protoKinds{U64: 9, Raw: []byte{1}}
	if e = UnmarshalProto([]byte{0x08, 0x01, 0x08, 0x02, 0x28, 0x02}, &out); e != nil || out.U32 != 2 || !out.Flag || out.U64 != 0 || out.Raw != nil {
		t.Fatalf("reset and overwrite: %+v %v", out, e)
	}
	// Repeated numeric fields decode from both unpacked and packed encodings.
	if e = UnmarshalProto([]byte{0x48, 0x00, 0x48, 0x01, 0x4a, 0x03, 0x02, 0xac, 0x02}, &out); e != nil || !reflect.DeepEqual(out.List, []uint32{0, 1, 2, 300}) {
		t.Fatalf("repeated: %v %v", out.List, e)
	}
	// Truncation to the declared width follows protobuf semantics.
	if e = UnmarshalProto([]byte{0x08, 0x81, 0x80, 0x80, 0x80, 0x10}, &out); e != nil || out.U32 != 1 {
		t.Fatalf("uint32 truncation: %d %v", out.U32, e)
	}

	for name, b := range map[string][]byte{
		"bytes into varint":  {0x0a, 0x00},
		"varint into bytes":  {0x40, 0x01},
		"varint into string": {0x38, 0x01},
		"varint into float":  {0x30, 0x01},
		"fixed32 into bool":  {0x2d, 0, 0, 0, 0},
		"varint into nested": {0x50, 0x01},
		"malformed nested":   {0x52, 0x01, 0x08},
		"malformed repeated": {0x5a, 0x02, 0x0a, 0x05},
		"bad packed varint":  {0x4a, 0x01, 0x80},
		"malformed message":  {0x08},
	} {
		if e := UnmarshalProto(b, &out); e == nil {
			t.Errorf("%s: accepted %x", name, b)
		}
	}
	if e = UnmarshalProto(nil, out); e == nil {
		t.Error("unmarshalled into a non-pointer")
	}
	if e = UnmarshalProto(nil, (*protoKinds)(nil)); e == nil {
		t.Error("unmarshalled into a nil pointer")
	}
	if _, e = MarshalProto((*protoKinds)(nil)); e == nil {
		t.Error("marshalled a nil pointer")
	}
	if _, e = MarshalProto(42); e == nil {
		t.Error("marshalled a non-struct")
	}
	if _, e = MarshalProto(struct {
		Bad complex64 `pb:"1"`
	}{}); e == nil {
		t.Error("marshalled an unsupported kind")
	}
}

func TestProtoNestedMessages(t *testing.T) {
	clock := ServerTime{F1: DateTime{F1: 2026, F2: 12, F3: 6, F4: 1, F5: 2, F6: 3, F7: 4}}
	encoded, e := clock.MarshalBinary()
	want := []byte{0x0a, 15, 0x08, 0xea, 0x0f, 0x10, 12, 0x18, 6, 0x20, 1, 0x28, 2, 0x30, 3, 0x38, 4}
	if e != nil || !bytes.Equal(encoded, want) {
		t.Fatalf("ServerTime %x: %v", encoded, e)
	}
	var gotClock ServerTime
	if e = gotClock.UnmarshalBinary(encoded); e != nil || !reflect.DeepEqual(gotClock, clock) {
		t.Fatalf("ServerTime %+v: %v", gotClock, e)
	}

	if encoded, e = (AvailableBossMissionList{}).MarshalBinary(); e != nil || len(encoded) != 0 {
		t.Fatalf("empty list %x: %v", encoded, e)
	}
	var none AvailableBossMissionList
	if e = none.UnmarshalBinary(nil); e != nil || len(none.F1) != 0 {
		t.Fatalf("empty list %+v: %v", none, e)
	}

	dtA := DateTime{F1: 2026, F2: 12, F3: 6}
	dtB := DateTime{F1: 2026, F2: 12, F3: 7}
	list := AvailableBossMissionList{F1: []BossMissionInfo{{F1: 1, F2: dtA}, {F1: 300, F3: dtB}}}
	encoded, e = list.MarshalBinary()
	if e != nil {
		t.Fatalf("mission list: %v", e)
	}
	var gotList AvailableBossMissionList
	if e = gotList.UnmarshalBinary(encoded); e != nil || !reflect.DeepEqual(gotList, list) {
		t.Fatalf("mission list %+v: %v", gotList, e)
	}

	// Unknown fields survive at every nesting level.
	nested := []byte{0x0a, 5, 0x08, 1, 0x98, 0x06, 7, 0x98, 0x06, 8}
	if e = gotList.UnmarshalBinary(nested); e != nil || len(gotList.F1) != 1 || len(gotList.F1[0].Unknown) != 1 || len(gotList.Unknown) != 1 {
		t.Fatalf("unknown fields %+v: %v", gotList, e)
	}
	if u := gotList.F1[0].Unknown[0]; u.Number != 99 || u.Value != 7 {
		t.Fatalf("nested unknown %+v", u)
	}
	if u := gotList.Unknown[0]; u.Number != 99 || u.Value != 8 {
		t.Fatalf("outer unknown %+v", u)
	}
	if encoded, e = gotList.MarshalBinary(); e != nil {
		t.Fatalf("unknown fields re-encode: %v", e)
	}
	var redecoded AvailableBossMissionList
	if e = redecoded.UnmarshalBinary(encoded); e != nil || !reflect.DeepEqual(redecoded, gotList) {
		t.Fatalf("unknown fields round trip %+v: %v", redecoded, e)
	}
}

func TestDumpProto(t *testing.T) {
	if got := DumpProto(nil); got != "" {
		t.Errorf("empty dump %q", got)
	}
	got := DumpProto([]byte{0x08, 0x05, 0x12, 0x02, 'h', 'i', 0x1d, 0x10, 0, 0, 0})
	want := "f1(wire=0)=5 (0x5)\nf2(wire=2)=6869 (\"hi\")\nf3(wire=5)=16 (0x10)\n"
	if got != want {
		t.Errorf("dump %q, want %q", got, want)
	}
	if got = DumpProto([]byte{0x08}); !strings.HasPrefix(got, "malformed: ") || !strings.HasSuffix(got, "raw=08") {
		t.Errorf("malformed dump %q", got)
	}
}

func TestPhase1MessagesRoundTrip(t *testing.T) {
	text := []byte("synthetic")
	for _, m := range []any{
		&GetServiceStatus{F1: 1, F2: text, F3: []byte{1}, F4: math.MaxUint64},
		&GetServiceStatusResponse{F1: 2, F2: text, F3: true, F4: -3},
		&WaitForUserLogin{F1: text, F2: 7},
		&DateTime{F1: 2026, F2: 12, F3: 31, F4: 23, F5: 59, F6: 59, F7: 999},
		&GetServerDateTime{F1: 1},
		&ServerTime{F1: DateTime{F1: 2026, F2: 1, F3: 2}},
		&ServerPing{F1: math.MaxUint64},
		&RequestCheckValidPlayer{F1: 4},
		&RequestRegisterPlayer{F1: text, F2: []byte{2}, F3: []byte{3}, F4: 4, F5: 5, F6: 6, F7: 7, F8: 8},
		&CreateUserInfo{F1: text, F2: []byte{2}, F3: []byte{3}},
		&GetUserInfo{F1: text},
		&GetUserInfoByPlayerID{F1: 9},
		&ModifyUserInfo{F1: 1, F2: text, F3: []byte{3}, F4: 4, F5: 5, F6: 6, F7: 7},
		&RequestCheckRegulationData{F2: text},
		&RegulationCheckResult{F1: true, F2: 1, F3: 2},
		&RequestSyncOfflineData{
			F1: 1,
			F2: []FixedPartsInfo{{F1: 10, F2: 420, F3: 10}},
			F3: []uint64{10001, 10002},
			F4: []SyncKeyItemInfo{{F1: 0x20001, F2: 153}},
		},
		&RequestSyncMoney{F4: 123456789012},
		&SyncMoneyResult{F1: 123456789012},
		&CreateTeam{F1: 1, F3: text, F4: []byte{4}, F7: -1, F8: []byte{8}, F9: 9, F10: 10, F11: 11, F14: 14, F15: 15, F18: 18, F20: 20, F21: 21, F22: 22},
		&GetTeamInfo{F1: 2, F2: 103},
		&TeamMemberInfo{F1: 1, F2: 2, F3: 3},
		&ColorARGB32{F1: 255, F2: 10, F3: 20, F4: 30},
		&UpdateDateInfo{F1: 1, F2: text, F3: []byte{3}, F4: DateTime{F1: 2026, F2: 12, F3: 6}, F5: []byte{5}},
		&TeamInfo{F1: 1, F3: text, F4: []byte{4}, F6: 6, F7: []TeamMemberInfo{{F1: 1, F2: 1, F3: 0}}, F8: 8, F9: 9, F10: 10, F11: 11, F12: ColorARGB32{F1: 255}, F14: 14, F15: 15, F16: -16, F17: []byte{17}, F18: 18, F20: 20, F21: 21, F22: 22, F23: 23, F24: 24, F27: []byte{27}, F30: 30, F31: 31, F32: 32, F33: UpdateDateInfo{F2: []byte{}, F3: []byte{}, F5: []byte{}}, F34: UpdateDateInfo{F2: []byte{}, F3: []byte{}, F5: []byte{}}, F35: []byte{35}, F36: 36, F37: 37, F38: UpdateDateInfo{F2: []byte{}, F3: []byte{}, F5: []byte{}}},
		&UserInfo{F1: 1, F2: text, F3: 3, F4: []byte{4}, F5: []byte{5}, F6: 6, F7: 7, F8: 8, F9: 9, F10: 10, F11: 11, F12: []byte{12}, F13: 13, F14: true},
		&TeamSearchItem{F1: 1, F2: text, F4: 4, F5: 5, F6: 6, F7: 7, F8: 2, F9: 1},
		&RequestSearchTeamIDList{F1: 32, F2: 0, F3: []TeamSearchItem{{F1: 1, F2: text}, {F1: 7, F8: 2}}, F4: 1},
		&SearchTeamIDList{F1: []uint32{1, 2, 70000}},
		&RequestGetWorldIDList{F1: 1},
		&WorldIDList{F1: []uint32{1}},
		&RequestGetAreaIDList{F3: 3},
		&AreaIDList{F1: []uint32{4, 5}},
		&RequestGetAvailableBossMissionList{F2: 2},
		&AvailableBossMissionList{F1: []BossMissionInfo{{F1: 1, F2: DateTime{F1: 2026}}, {F1: 2, F3: DateTime{F2: 12}}}},
		&BossMissionInfo{F1: 1, F2: DateTime{F1: 2026}, F3: DateTime{F2: 12}},
		&RequestGetPlayerEmblem{F1: 1},
		&PlayerEmblem{F1: text, F2: 42, F3: true},
		&RequestGetACData{F1: 1},
		&ACData{F1: text},
		&RequestRegisterACData{F1: 1, F2: text},
		&RequestGetDLCStatus{F1: 1, F2: 2},
		&DLCStatus{F1: 1, F2: 2, F3: 3, F4: 4, F5: 5},
		&RequestGetDLCAdditionalInfo{F1: 1, F2: 2},
		&DLCAdditionalInfo{F1: 1, F2: 2, F3: 3, F4: 4},
		&RequestGetPartsInventorySize{F1: 1, F2: 2},
		&PartsInventorySize{F1: 100},
		&RequestGetGarageCustomInfo{F1: 1, F2: 2},
		&GarageCustomInfo{F1: 1, F2: 2},
		&RequestGetWorldDataForAreaMenu{F1: 1, F2: 13, F3: 0, F4: 0, F5: 16},
		&AreaInfo{F1: 13, F2: 1, F3: 2, F4: text, F6: 6, F7: 7, F8: 8, F9: 9},
		&AreaDataForAreaMenu{F1: AreaInfo{F1: 13, F2: 1, F4: text}},
		&WorldDataForAreaMenu{F1: 13, F2: []AreaDataForAreaMenu{{F1: AreaInfo{F1: 13, F2: 1, F4: text}}}},
		&RequestGetWorldInfo{F1: 13},
		&WorldInfo{F1: 13, F2: DateTime{F1: 2026, F2: 12, F3: 6}, F3: DateTime{F1: 2026, F2: 12, F3: 7}, F4: true, F5: false, F6: DateTime{F1: 2026, F2: 12, F3: 8}, F7: true, F8: 5},
		&ServerPing{F1: 5, Unknown: []Field{{Number: 99, Wire: 0, Value: 7}}},
	} {
		name := reflect.TypeOf(m).Elem().Name()
		encoded, e := MarshalProto(m)
		if e != nil {
			t.Errorf("%s: %v", name, e)
			continue
		}
		fresh := reflect.New(reflect.TypeOf(m).Elem()).Interface()
		if e = UnmarshalProto(encoded, fresh); e != nil {
			t.Errorf("%s: %v", name, e)
			continue
		}
		if !reflect.DeepEqual(m, fresh) {
			t.Errorf("%s: round trip\n in %+v\nout %+v", name, m, fresh)
		}
		if again, e := MarshalProto(fresh); e != nil || !bytes.Equal(again, encoded) {
			t.Errorf("%s: re-encoding differs: %v", name, e)
		}
		if strings.HasPrefix(DumpProto(encoded), "malformed") {
			t.Errorf("%s: dump rejected its own encoding", name)
		}
	}

	// The Gate reply the client waits for: f1=2 with defaulted f3/f4.
	encoded, e := (GetServiceStatusResponse{F1: 2}).MarshalBinary()
	if e != nil || !bytes.Equal(encoded, []byte{0x08, 0x02, 0x18, 0x00, 0x20, 0x00}) {
		t.Fatalf("GetServiceStatusResponse %x: %v", encoded, e)
	}
	// A negative int32 arrives sign-extended to ten bytes.
	var status GetServiceStatusResponse
	if e = status.UnmarshalBinary([]byte{0x20, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}); e != nil || status.F4 != -1 {
		t.Fatalf("negative int32 %d: %v", status.F4, e)
	}
	var login WaitForUserLogin
	if e = login.UnmarshalBinary([]byte{0x0a, 0x02, 'i', 'd', 0x10, 0x03}); e != nil || string(login.F1) != "id" || login.F2 != 3 {
		t.Fatalf("WaitForUserLogin %+v: %v", login, e)
	}
}
