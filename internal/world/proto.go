// SPDX-License-Identifier: MIT
package world

import (
	"encoding/binary"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
)

// Field keeps raw unknown values losslessly. Bytes is owned by the parsed message.
type Field struct {
	Number int
	Wire   byte
	Value  uint64
	Bytes  []byte
}
type ProtoWriter []byte

func (w *ProtoWriter) Varint(n int, v uint64) {
	*w = binary.AppendUvarint(*w, uint64(n)<<3)
	*w = binary.AppendUvarint(*w, v)
}
func (w *ProtoWriter) Int32(n int, v int32)  { w.Varint(n, uint64(int64(v))) }
func (w *ProtoWriter) Int64(n int, v int64)  { w.Varint(n, uint64(v)) }
func (w *ProtoWriter) SInt64(n int, v int64) { w.Varint(n, uint64(v<<1)^uint64(v>>63)) }
func (w *ProtoWriter) SInt32(n int, v int32) { w.Varint(n, uint64(uint32(v<<1)^uint32(v>>31))) }
func ZigZag64(v uint64) int64                { return int64(v>>1) ^ -int64(v&1) }
func ZigZag32(v uint64) int32                { return int32(v>>1) ^ -int32(v&1) }
func (w *ProtoWriter) Bool(n int, v bool) {
	var x uint64
	if v {
		x = 1
	}
	w.Varint(n, x)
}
func (w *ProtoWriter) Fixed32(n int, v uint32) {
	*w = binary.AppendUvarint(*w, uint64(n)<<3|5)
	*w = binary.LittleEndian.AppendUint32(*w, v)
}
func (w *ProtoWriter) Float(n int, v float32) { w.Fixed32(n, math.Float32bits(v)) }
func (w *ProtoWriter) Fixed64(n int, v uint64) {
	*w = binary.AppendUvarint(*w, uint64(n)<<3|1)
	*w = binary.LittleEndian.AppendUint64(*w, v)
}
func (w *ProtoWriter) Bytes(n int, v []byte) {
	*w = binary.AppendUvarint(*w, uint64(n)<<3|2)
	*w = binary.AppendUvarint(*w, uint64(len(v)))
	*w = append(*w, v...)
}
func (w *ProtoWriter) String(n int, v string) { w.Bytes(n, []byte(v)) }

const maxProtoFields = 8192

func ParseProto(b []byte) ([]Field, error) {
	var out []Field
	for len(b) > 0 {
		if len(out) >= maxProtoFields {
			return nil, fmt.Errorf("too many protobuf fields")
		}
		key, n := binary.Uvarint(b)
		if n <= 0 || key>>3 == 0 || key>>3 > 0x1fffffff {
			return nil, fmt.Errorf("invalid protobuf tag")
		}
		b = b[n:]
		f := Field{Number: int(key >> 3), Wire: byte(key & 7)}
		switch f.Wire {
		case 0:
			v, n := binary.Uvarint(b)
			if n <= 0 {
				return nil, fmt.Errorf("invalid varint")
			}
			f.Value = v
			b = b[n:]
		case 1:
			if len(b) < 8 {
				return nil, fmt.Errorf("short fixed64")
			}
			f.Value = binary.LittleEndian.Uint64(b)
			b = b[8:]
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 {
				return nil, fmt.Errorf("invalid protobuf length")
			}
			b = b[n:]
			if l > uint64(len(b)) {
				return nil, fmt.Errorf("short protobuf bytes")
			}
			f.Bytes = append([]byte{}, b[:int(l)]...)
			b = b[int(l):]
		case 5:
			if len(b) < 4 {
				return nil, fmt.Errorf("short fixed32")
			}
			f.Value = uint64(binary.LittleEndian.Uint32(b))
			b = b[4:]
		default:
			return nil, fmt.Errorf("unsupported protobuf wire %d", f.Wire)
		}
		out = append(out, f)
	}
	return out, nil
}
func DumpProto(b []byte) string {
	fs, e := ParseProto(b)
	if e != nil {
		return fmt.Sprintf("malformed: %v raw=%x", e, b)
	}
	var out strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&out, "f%d(wire=%d)=", f.Number, f.Wire)
		if f.Wire == 2 {
			fmt.Fprintf(&out, "%x (%q)", f.Bytes, f.Bytes)
		} else {
			fmt.Fprintf(&out, "%d (0x%x)", f.Value, f.Value)
		}
		out.WriteByte('\n')
	}
	return out.String()
}
func writeField(w *ProtoWriter, f Field) {
	switch f.Wire {
	case 0:
		w.Varint(f.Number, f.Value)
	case 1:
		w.Fixed64(f.Number, f.Value)
	case 2:
		w.Bytes(f.Number, f.Bytes)
	case 5:
		w.Fixed32(f.Number, uint32(f.Value))
	}
}

// MarshalProto encodes the small numeric-tagged Phase 1 structs below. Scalar
// fields are emitted even when zero, supporting proto2 required/default fields.
func MarshalProto(message any) ([]byte, error) {
	v := reflect.ValueOf(message)
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil, fmt.Errorf("nil protobuf message")
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return nil, fmt.Errorf("expected protobuf struct")
	}
	var w ProtoWriter
	for i := 0; i < v.NumField(); i++ {
		sf := v.Type().Field(i)
		f := v.Field(i)
		if sf.Name == "Unknown" {
			for _, u := range f.Interface().([]Field) {
				writeField(&w, u)
			}
			continue
		}
		n, e := strconv.Atoi(sf.Tag.Get("pb"))
		if e != nil {
			continue
		}
		if f.Kind() == reflect.Slice && f.Type().Elem().Kind() != reflect.Uint8 {
			for j := 0; j < f.Len(); j++ {
				if e := writeValue(&w, n, f.Index(j)); e != nil {
					return nil, e
				}
			}
		} else if e := writeValue(&w, n, f); e != nil {
			return nil, e
		}
	}
	return []byte(w), nil
}
func writeValue(w *ProtoWriter, n int, v reflect.Value) error {
	switch v.Kind() {
	case reflect.Uint32, reflect.Uint64:
		w.Varint(n, v.Uint())
	case reflect.Int32, reflect.Int64:
		w.Varint(n, uint64(v.Int()))
	case reflect.Bool:
		w.Bool(n, v.Bool())
	case reflect.Float32:
		w.Float(n, float32(v.Float()))
	case reflect.String:
		w.String(n, v.String())
	case reflect.Slice:
		if v.IsNil() {
			return nil
		}
		w.Bytes(n, v.Bytes())
	case reflect.Pointer:
		if v.IsNil() {
			return nil
		}
		return writeValue(w, n, v.Elem())
	case reflect.Struct:
		b, e := MarshalProto(v.Interface())
		if e != nil {
			return e
		}
		w.Bytes(n, b)
	default:
		return fmt.Errorf("unsupported protobuf field %v", v.Kind())
	}
	return nil
}
func UnmarshalProto(b []byte, message any) error {
	fs, e := ParseProto(b)
	if e != nil {
		return e
	}
	v := reflect.ValueOf(message)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("expected protobuf struct pointer")
	}
	v = v.Elem()
	v.Set(reflect.Zero(v.Type()))
	fields := make(map[int]int)
	for i := 0; i < v.NumField(); i++ {
		n, e := strconv.Atoi(v.Type().Field(i).Tag.Get("pb"))
		if e == nil {
			fields[n] = i
		}
	}
	for _, f := range fs {
		i, ok := fields[f.Number]
		if !ok {
			u := v.FieldByName("Unknown")
			if u.IsValid() {
				u.Set(reflect.Append(u, reflect.ValueOf(f)))
			}
			continue
		}
		dst := v.Field(i)
		if dst.Kind() == reflect.Slice && dst.Type().Elem().Kind() != reflect.Uint8 {
			// Accept packed numeric repeated fields as well as the traced unpacked form.
			elem := dst.Type().Elem()
			if f.Wire == 2 && (elem.Kind() == reflect.Uint32 || elem.Kind() == reflect.Uint64) {
				data := f.Bytes
				for len(data) > 0 {
					if dst.Len() >= maxProtoFields {
						return fmt.Errorf("too many packed repeated elements")
					}
					x, n := binary.Uvarint(data)
					if n <= 0 {
						return fmt.Errorf("invalid packed varint")
					}
					data = data[n:]
					item := reflect.New(elem).Elem()
					item.SetUint(x)
					dst.Set(reflect.Append(dst, item))
				}
				continue
			}
			item := reflect.New(elem).Elem()
			if e := readValue(f, item); e != nil {
				return e
			}
			dst.Set(reflect.Append(dst, item))
		} else if e := readValue(f, dst); e != nil {
			return e
		}
	}
	return nil
}
func readValue(f Field, v reflect.Value) error {
	if v.Kind() == reflect.Pointer {
		ptr := reflect.New(v.Type().Elem())
		if err := readValue(f, ptr.Elem()); err != nil {
			return err
		}
		v.Set(ptr)
		return nil
	}
	wire := byte(0)
	switch v.Kind() {
	case reflect.String, reflect.Struct, reflect.Slice:
		wire = 2
	case reflect.Float32:
		wire = 5
	}
	if wire != f.Wire {
		return fmt.Errorf("f%d: expected wire %d, got %d", f.Number, wire, f.Wire)
	}
	switch v.Kind() {
	case reflect.Uint32, reflect.Uint64:
		v.SetUint(f.Value)
	case reflect.Int32, reflect.Int64:
		v.SetInt(int64(f.Value))
	case reflect.Bool:
		v.SetBool(f.Value != 0)
	case reflect.Float32:
		v.SetFloat(float64(math.Float32frombits(uint32(f.Value))))
	case reflect.String:
		v.SetString(string(f.Bytes))
	case reflect.Slice:
		v.SetBytes(f.Bytes)
	case reflect.Struct:
		return UnmarshalProto(f.Bytes, v.Addr().Interface())
	default:
		return fmt.Errorf("unsupported protobuf type")
	}
	return nil
}

// Numeric field names are intentional: the supplied wire inventory does not
// establish semantic names or true cardinality for most fields. Unresolved
// field_None entries remain in Unknown rather than receiving guessed tags.

type GetServiceStatus struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	F3      []byte `pb:"3"`
	F4      uint64 `pb:"4"`
	Unknown []Field
}

func (m GetServiceStatus) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *GetServiceStatus) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type GetServiceStatusResponse struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	F3      bool   `pb:"3"`
	F4      int32  `pb:"4"`
	Unknown []Field
}

func (m GetServiceStatusResponse) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *GetServiceStatusResponse) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type WaitForUserLogin struct {
	F1      []byte `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m WaitForUserLogin) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *WaitForUserLogin) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type DateTime struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	F6      uint32 `pb:"6"`
	F7      uint32 `pb:"7"`
	Unknown []Field
}

func (m DateTime) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *DateTime) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type GetServerDateTime struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

func (m GetServerDateTime) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *GetServerDateTime) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type ServerTime struct {
	F1      DateTime `pb:"1"`
	Unknown []Field
}

func (m ServerTime) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *ServerTime) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type ServerPing struct {
	F1      uint64 `pb:"1"`
	Unknown []Field
}

func (m ServerPing) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *ServerPing) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestCheckValidPlayer struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

func (m RequestCheckValidPlayer) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestCheckValidPlayer) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestRegisterPlayer struct {
	F1      []byte `pb:"1"`
	F2      []byte `pb:"2"`
	F3      []byte `pb:"3"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	F6      uint32 `pb:"6"`
	F7      uint32 `pb:"7"`
	F8      uint64 `pb:"8"`
	Unknown []Field
}

func (m RequestRegisterPlayer) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestRegisterPlayer) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type CreateUserInfo struct {
	F1      []byte `pb:"1"`
	F2      []byte `pb:"2"`
	F3      []byte `pb:"3"`
	Unknown []Field
}

func (m CreateUserInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *CreateUserInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type GetUserInfo struct {
	F1      []byte `pb:"1"`
	Unknown []Field
}

func (m GetUserInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *GetUserInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type GetUserInfoByPlayerID struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

func (m GetUserInfoByPlayerID) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *GetUserInfoByPlayerID) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type ModifyUserInfo struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	F3      []byte `pb:"3"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	F6      uint32 `pb:"6"`
	F7      uint32 `pb:"7"`
	Unknown []Field
}

func (m ModifyUserInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *ModifyUserInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestCheckRegulationData struct {
	F2      []byte `pb:"2"`
	Unknown []Field
}

func (m RequestCheckRegulationData) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestCheckRegulationData) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RegulationCheckResult struct {
	F1      bool   `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	Unknown []Field
}

func (m RegulationCheckResult) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RegulationCheckResult) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type FixedPartsInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	Unknown []Field
}

func (m FixedPartsInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *FixedPartsInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type SyncKeyItemInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m SyncKeyItemInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *SyncKeyItemInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

// RequestSyncOfflineData (RPC 1144, func_017459A0):
// F1=playerID, F2=offline-acquired parts to add (unique_id <= 9999),
// F3=online part unique_ids (> 9999) sold/discarded offline to delete,
// F4=offline-unlocked KeyItems (0x20000|id decals, 0x30000|id workshop themes).
type RequestSyncOfflineData struct {
	F1      uint32            `pb:"1"`
	F2      []FixedPartsInfo  `pb:"2"`
	F3      []uint64          `pb:"3"`
	F4      []SyncKeyItemInfo `pb:"4"`
	Unknown []Field
}

func (m RequestSyncOfflineData) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestSyncOfflineData) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestSyncMoney struct {
	F1      uint32 `pb:"1"`
	F2      uint64 `pb:"2"`
	F3      uint64 `pb:"3"`
	F4      uint64 `pb:"4"`
	Unknown []Field
}

func (m RequestSyncMoney) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestSyncMoney) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type SyncMoneyResult struct {
	F1      uint64 `pb:"1"`
	Unknown []Field
}

func (m SyncMoneyResult) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *SyncMoneyResult) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type CreateTeam struct {
	F1      uint32 `pb:"1"`
	F3      []byte `pb:"3"`
	F4      []byte `pb:"4"`
	F7      int32  `pb:"7"`
	F8      []byte `pb:"8"`
	F9      uint32 `pb:"9"`
	F10     uint32 `pb:"10"`
	F11     uint32 `pb:"11"`
	F14     uint32 `pb:"14"`
	F15     uint32 `pb:"15"`
	F18     uint32 `pb:"18"`
	F20     uint32 `pb:"20"`
	F21     uint32 `pb:"21"`
	F22     uint32 `pb:"22"`
	Unknown []Field
}

func (m CreateTeam) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *CreateTeam) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

// GetTeamInfo (RPC 1005, client builder func_016FB3C0): F1=teamID, F2=playerID.
type GetTeamInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m GetTeamInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *GetTeamInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type TeamMemberInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	Unknown []Field
}

func (m TeamMemberInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *TeamMemberInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type ColorARGB32 struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	Unknown []Field
}

func (m ColorARGB32) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *ColorARGB32) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type UpdateDateInfo struct {
	F1      uint32   `pb:"1"`
	F2      []byte   `pb:"2"`
	F3      []byte   `pb:"3"`
	F4      DateTime `pb:"4"`
	F5      []byte   `pb:"5"`
	Unknown []Field
}

func (m UpdateDateInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *UpdateDateInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type TeamInfo struct {
	F1      uint32           `pb:"1"`
	F3      []byte           `pb:"3"`
	F4      []byte           `pb:"4"`
	F6      uint64           `pb:"6"`
	F7      []TeamMemberInfo `pb:"7"`
	F8      uint32           `pb:"8"`
	F9      uint32           `pb:"9"`
	F10     uint32           `pb:"10"`
	F11     uint32           `pb:"11"`
	F12     ColorARGB32      `pb:"12"`
	F14     uint32           `pb:"14"`
	F15     uint32           `pb:"15"`
	F16     int32            `pb:"16"`
	F17     []byte           `pb:"17"`
	F18     uint32           `pb:"18"`
	F20     uint32           `pb:"20"`
	F21     uint64           `pb:"21"`
	F22     uint32           `pb:"22"`
	F23     uint64           `pb:"23"`
	F24     uint32           `pb:"24"`
	F27     []byte           `pb:"27"`
	F30     uint64           `pb:"30"`
	F31     uint64           `pb:"31"`
	F32     uint64           `pb:"32"`
	F33     UpdateDateInfo   `pb:"33"`
	F34     UpdateDateInfo   `pb:"34"`
	F35     []byte           `pb:"35"`
	F36     uint32           `pb:"36"`
	F37     uint32           `pb:"37"`
	F38     UpdateDateInfo   `pb:"38"`
	Unknown []Field
}

func (m TeamInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *TeamInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type UserInfo struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      []byte `pb:"4"`
	F5      []byte `pb:"5"`
	F6      uint64 `pb:"6"`
	F7      uint32 `pb:"7"`
	F8      uint32 `pb:"8"`
	F9      uint32 `pb:"9"`
	F10     uint32 `pb:"10"`
	F11     uint64 `pb:"11"`
	F12     []byte `pb:"12"`
	F13     uint32 `pb:"13"`
	F14     bool   `pb:"14"`
	Unknown []Field
}

func (m UserInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *UserInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

// TeamSearchItem (ACVRequestMessage.TeamSearchItem, MergePartialFromCodedStream
// 0x01800748) carries one filter predicate in RequestSearchTeamIDList.F3.
// Field 3 is unused in the compiled schema; F1 selects the predicate kind:
// 1=TeamName (F2), 3=Language (F4), 4=Nationality (F5), 5=Stance (F6),
// 6=Base (F7), 7=JoinType (F8, 0..3), 8=Activity (F9, 0/1).
type TeamSearchItem struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	F6      uint32 `pb:"6"`
	F7      uint32 `pb:"7"`
	F8      uint32 `pb:"8"`
	F9      uint32 `pb:"9"`
	Unknown []Field
}

func (m TeamSearchItem) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *TeamSearchItem) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

// RequestSearchTeamIDList (0x0180A3C0): F1=maxCount (32), F2=offset (0),
// F3=repeated TeamSearchItem predicates, F4=sortOrder (0/1).
type RequestSearchTeamIDList struct {
	F1      uint64           `pb:"1"`
	F2      uint64           `pb:"2"`
	F3      []TeamSearchItem `pb:"3"`
	F4      uint32           `pb:"4"`
	Unknown []Field
}

func (m RequestSearchTeamIDList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestSearchTeamIDList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type SearchTeamIDList struct {
	F1      []uint32 `pb:"1"`
	Unknown []Field
}

func (m SearchTeamIDList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *SearchTeamIDList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetWorldIDList struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

func (m RequestGetWorldIDList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetWorldIDList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type WorldIDList struct {
	F1      []uint32 `pb:"1"`
	Unknown []Field
}

func (m WorldIDList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *WorldIDList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetAreaIDList struct {
	F3      uint32 `pb:"3"`
	Unknown []Field
}

func (m RequestGetAreaIDList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetAreaIDList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type AreaIDList struct {
	F1      []uint32 `pb:"1"`
	Unknown []Field
}

func (m AreaIDList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *AreaIDList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetAvailableBossMissionList struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m RequestGetAvailableBossMissionList) MarshalBinary() ([]byte, error) { return MarshalProto(m) }
func (m *RequestGetAvailableBossMissionList) UnmarshalBinary(b []byte) error {
	return UnmarshalProto(b, m)
}

type AvailableBossMissionList struct {
	F1      []BossMissionInfo `pb:"1"`
	Unknown []Field
}

func (m AvailableBossMissionList) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *AvailableBossMissionList) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type BossMissionInfo struct {
	F1      uint32   `pb:"1"`
	F2      DateTime `pb:"2"`
	F3      DateTime `pb:"3"`
	Unknown []Field
}

func (m BossMissionInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *BossMissionInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetPlayerEmblem struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

func (m RequestGetPlayerEmblem) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetPlayerEmblem) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type PlayerEmblem struct {
	F1      []byte `pb:"1"`
	F2      uint64 `pb:"2"`
	F3      bool   `pb:"3"`
	Unknown []Field
}

func (m PlayerEmblem) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *PlayerEmblem) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetACData struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m RequestGetACData) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetACData) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestRegisterACData struct {
	F1      uint32 `pb:"1"`
	F2      []byte `pb:"2"`
	Unknown []Field
}

func (m RequestRegisterACData) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestRegisterACData) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type ACData struct {
	F1      []byte `pb:"1"`
	Unknown []Field
}

func (m ACData) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *ACData) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetDLCStatus struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m RequestGetDLCStatus) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetDLCStatus) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type DLCStatus struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	Unknown []Field
}

func (m DLCStatus) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *DLCStatus) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetDLCAdditionalInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m RequestGetDLCAdditionalInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetDLCAdditionalInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type DLCAdditionalInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	Unknown []Field
}

func (m DLCAdditionalInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *DLCAdditionalInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetPartsInventorySize struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m RequestGetPartsInventorySize) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetPartsInventorySize) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type PartsInventorySize struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

func (m PartsInventorySize) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *PartsInventorySize) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetGarageCustomInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	Unknown []Field
}

func (m RequestGetGarageCustomInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetGarageCustomInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type GarageCustomInfo struct {
	F1      uint32 `pb:"1"`
	F2      uint64 `pb:"2"`
	Unknown []Field
}

func (m GarageCustomInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *GarageCustomInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetWorldDataForAreaMenu struct {
	F1      uint32 `pb:"1"`
	F2      uint32 `pb:"2"`
	F3      uint32 `pb:"3"`
	F4      uint32 `pb:"4"`
	F5      uint32 `pb:"5"`
	Unknown []Field
}

func (m RequestGetWorldDataForAreaMenu) MarshalBinary() ([]byte, error) { return MarshalProto(m) }
func (m *RequestGetWorldDataForAreaMenu) UnmarshalBinary(b []byte) error {
	return UnmarshalProto(b, m)
}

// AreaInfo::MergePartialFromCodedStream (0x0180AF60, mask 0x1FF except repeated F5)
// and RPC 1088 adapter (0x018AB388):
//
//	F1 = WorldID (13 on BLUS30516), F2 = AreaID (1..8 -> client 100..107 via +99),
//	F9 = scalar uint32 (NOT repeated).
type AreaInfo struct {
	F1      uint32           `pb:"1"`
	F2      uint32           `pb:"2"`
	F3      uint32           `pb:"3"`
	F4      []byte           `pb:"4"`
	F5      []OccupationInfo `pb:"5"`
	F6      uint32           `pb:"6"`
	F7      uint32           `pb:"7"`
	F8      uint32           `pb:"8"`
	F9      uint32           `pb:"9"`
	Unknown []Field
}

func (m AreaInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *AreaInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type AreaDataForAreaMenu struct {
	F1      AreaInfo                  `pb:"1"`
	F2      []DistrictDataForAreaMenu `pb:"2"`
	Unknown []Field
}

func (m AreaDataForAreaMenu) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *AreaDataForAreaMenu) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type WorldDataForAreaMenu struct {
	F1      uint32                    `pb:"1"`
	F2      []AreaDataForAreaMenu     `pb:"2"`
	F3      []WorldDataTerritoryGrade `pb:"3"`
	Unknown []Field
}

func (m WorldDataForAreaMenu) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *WorldDataForAreaMenu) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type RequestGetWorldInfo struct {
	F1      uint32 `pb:"1"`
	Unknown []Field
}

func (m RequestGetWorldInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *RequestGetWorldInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }

type WorldInfo struct {
	F1      uint32   `pb:"1"`
	F2      DateTime `pb:"2"`
	F3      DateTime `pb:"3"`
	F4      bool     `pb:"4"`
	F5      bool     `pb:"5"`
	F6      DateTime `pb:"6"`
	F7      bool     `pb:"7"`
	F8      uint32   `pb:"8"`
	Unknown []Field
}

func (m WorldInfo) MarshalBinary() ([]byte, error)  { return MarshalProto(m) }
func (m *WorldInfo) UnmarshalBinary(b []byte) error { return UnmarshalProto(b, m) }
