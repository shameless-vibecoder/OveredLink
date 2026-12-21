// SPDX-License-Identifier: MIT
package worldcore

import (
	"encoding/binary"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
)

// Field keeps raw unknown protobuf values losslessly. Bytes is owned by the parsed message.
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

const MaxProtoFields = 8192

func ParseProto(b []byte) ([]Field, error) {
	var out []Field
	for len(b) > 0 {
		if len(out) >= MaxProtoFields {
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

func WriteField(w *ProtoWriter, f Field) {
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

// MarshalProto encodes numeric-tagged (`pb:"N"`) structs. Scalar fields are
// emitted even when zero, supporting proto2 required/default fields.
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
				WriteField(&w, u)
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
			elem := dst.Type().Elem()
			if f.Wire == 2 && (elem.Kind() == reflect.Uint32 || elem.Kind() == reflect.Uint64) {
				data := f.Bytes
				for len(data) > 0 {
					if dst.Len() >= MaxProtoFields {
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
