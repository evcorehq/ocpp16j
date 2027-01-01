package ocpp16j

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	types "github.com/evcorehq/ocpp16types"
)

// References and rules that [PayloadError] cites for the faults that this
// package finds itself.
const (
	// ocppSection is the prefix of a section of OCPP 1.6.
	ocppSection = "OCPP 1.6 section "
	// securityPrefix starts a section of the Security Whitepaper, such as
	// "Security 5.1", as ocpp16types and ocpp16messages write it.
	securityPrefix = "Security "
	// securitySection is the prefix of a section of the Security
	// Whitepaper, which has its own section numbers.
	securitySection = "OCPP 1.6 Security section "
	// ojSection412 is the section of the UTF-8 and JSON rule.
	ojSection412 = "OCPP-J 1.6 section 4.1.2"
	// ojSection421 and ojSection422 state the Payload of a Call and of a
	// CallResult.
	ojSection421 = "OCPP-J 1.6 section 4.2.1"
	ojSection422 = "OCPP-J 1.6 section 4.2.2"
	// errata31 is the errata item that forbids extra fields.
	errata31 = "OCPP-J 1.6 errata v1.0, item 3.1"
	// extraFieldRule is the text of errata v1.0, item 3.1.
	extraFieldRule = "It is not allowed to add extra fields/values to OCPP " +
		"messages, this could cause interoperability issues in the field."
	// requiredRule is the first word of the description of a field with
	// cardinality 1..1 in the tables of chapters 6 and 7.
	requiredRule = "Required"
	// filledListRule is the rule of the JSON schema of a list that has at
	// least one item when it is present.
	filledListRule = "\"minItems\": 1"
)

// Field types of OCPP 1.6, as the tables of chapters 6 and 7 write them.
// A field with the wrong JSON type cites its field type as the rule.
const (
	typeInteger  = "integer"
	typeDateTime = "dateTime"
	typeText     = "Text"
	typeString   = "String"
	typeBoolean  = "boolean"
	typeDecimal  = "decimal"
	typeAnyURI   = "anyURI"
)

// integerBits makes strconv.ParseInt return a number in the range of
// [types.Integer], a signed 32-bit integer, on every platform.
const integerBits = 32

// integerRule is the Rule of ocpp16types for a value out of the range of
// [types.Integer]. On a 32-bit platform every int fits in that range, so
// types.NewInteger cannot reject a number that strconv.ParseInt cuts. The
// decoder then reports the fault itself, with the same Rule.
const integerRule = "package limit: a signed 32-bit integer, -2147483648 to " +
	"2147483647 (xs:int in the OCPP 1.6 SOAP schema)"

// noDigits is the position of the decimal point before the first digit.
const noDigits = 0

// Bytes that start a JSON value.
const (
	quote      = '"'
	arrayStart = '['
	minus      = '-'
)

// payloadKind tells a request from a confirmation, for the rule that the
// Payload is a JSON object (Table 4 for a Call, Table 5 for a CallResult).
type payloadKind bool

const (
	request      payloadKind = true
	confirmation payloadKind = false
)

// rule returns the Payload rule of Table 4 or 5 for the kind.
func (k payloadKind) rule() string {
	if k == request {
		return callPayloadRule
	}

	return callResultPayloadRule
}

// section returns the section of the Payload rule for the kind.
func (k payloadKind) section() string {
	if k == request {
		return ojSection421
	}

	return ojSection422
}

// noFaults is the count of a decoder with no faults.
const noFaults = 0

// maxFaults is the largest number of faults that an error for one Payload
// joins. A Payload of 1 MiB can hold 300,000 empty items, and an error for each
// of them would take hundreds of MiB.
const maxFaults = 100

// decoder collects the faults of one Payload, up to maxFaults.
type decoder struct {
	errs []error
	// faults is the number of all faults, also of those that errs leaves
	// out.
	faults int
}

// newDecoder returns a decoder without a fault.
func newDecoder() *decoder {
	return &decoder{errs: nil, faults: noFaults}
}

// add records a fault.
func (d *decoder) add(err *PayloadError) {
	d.faults++

	if len(d.errs) < maxFaults {
		d.errs = append(d.errs, err)
	}
}

// count returns the number of faults so far.
func (d *decoder) count() int {
	return d.faults
}

// isFull tells that the error has room for no other fault, so the rest of a
// list does not need to be read.
func (d *decoder) isFull() bool {
	return d.faults >= maxFaults
}

// err returns the faults joined, or nil.
func (d *decoder) err() error {
	return errors.Join(d.errs...)
}

// fault records a fault that this package found.
func (d *decoder) fault(
	code ErrorCode,
	field, value, rule, section string,
) {
	d.add(&PayloadError{
		Field:     field,
		Value:     value,
		ErrorCode: code,
		Rule:      rule,
		Section:   section,
		Err:       ErrInvalidMessage,
	})
}

// typeFault records a field with the wrong JSON type.
func (d *decoder) typeFault(field, value, fieldType, section string) {
	d.fault(
		ErrorCodeTypeConstraintViolation, field, value, fieldType, section,
	)
}

// valueFaults records each *ocpp16types.ValidationError in err as a
// PropertyConstraintViolation of the field at path. value is the JSON
// value as received.
func (d *decoder) valueFaults(path, value, section string, err error) {
	d.typesFaults(path, value, section, err, propertyFault)
}

// buildFaults records the errors of a constructor of a class or a message.
// Such a constructor returns ErrEmptyValue only for an empty list with
// cardinality 1..*, an OccurenceConstraintViolation; any other error is a
// PropertyConstraintViolation.
func (d *decoder) buildFaults(path, section string, err error) {
	d.typesFaults(path, "", section, err, buildFault)
}

// propertyFault returns the ErrorCode of a value that a value constructor
// of ocpp16types rejects.
func propertyFault(error) ErrorCode {
	return ErrorCodePropertyConstraintViolation
}

// buildFault returns the ErrorCode of an error of a constructor of a class
// or a message.
func buildFault(cause error) ErrorCode {
	if errors.Is(cause, types.ErrEmptyValue) {
		return ErrorCodeOccurenceConstraintViolation
	}

	return ErrorCodePropertyConstraintViolation
}

// typesFaults records each *ocpp16types.ValidationError in err, with the
// ErrorCode that codeOf returns for it.
func (d *decoder) typesFaults(
	path, value, section string,
	err error,
	codeOf func(error) ErrorCode,
) {
	for _, cause := range types.ValidationErrors(err) {
		causeSection := section
		if cause.Section != "" {
			causeSection = sectionName(cause.Section)
		}

		causeValue := value
		if causeValue == "" {
			causeValue = cause.Value
		}

		d.add(&PayloadError{
			Field:     joinPath(path, cause.Field),
			Value:     causeValue,
			ErrorCode: codeOf(cause),
			Rule:      cause.Rule,
			Section:   causeSection,
			Err:       cause,
		})
	}
}

// sectionName returns the full name of section, a section of OCPP 1.6 such
// as "6.1", or of the Security Whitepaper such as "Security 5.1".
func sectionName(section string) string {
	if number, found := strings.CutPrefix(section, securityPrefix); found {
		return securitySection + number
	}

	return ocppSection + section
}

// joinPath returns the path of field inside the object at path.
func joinPath(path, field string) string {
	switch {
	case field == "":
		return path
	case path == "":
		return field
	case field[firstByte] == arrayStart:
		return path + field
	default:
		return path + "." + field
	}
}

// indexPath returns the path of item index of the list at path.
func indexPath(path string, index int) string {
	return path + "[" + strconv.Itoa(index) + "]"
}

// object reads the fields of one JSON object of a Payload.
type object struct {
	dec     *decoder
	path    string
	section string
	fields  map[string]json.RawMessage
}

// openPayload reads payload as the Payload of a message of kind, whose
// fields section states. It returns the object of the Payload, or false
// after it records a fault if payload is not valid JSON, not a JSON object
// and not null. A null Payload has no fields.
func openPayload(
	dec *decoder,
	payload json.RawMessage,
	kind payloadKind,
	section string,
) (*object, bool) {
	if checkJSON(fieldPayload, payload) != nil {
		dec.fault(
			ErrorCodeFormationViolation, "", string(payload),
			jsonRule, ojSection412,
		)

		return nil, false
	}

	fields := map[string]json.RawMessage{}

	unmarshalErr := json.Unmarshal(payload, &fields)
	if unmarshalErr != nil {
		dec.fault(
			ErrorCodeFormationViolation, "", string(payload),
			kind.rule(), kind.section(),
		)

		return nil, false
	}

	return &object{
		dec:     dec,
		path:    "",
		section: sectionName(section),
		fields:  fields,
	}, true
}

// child reads raw, the value of the field at path, as a JSON object whose
// fields section states. It records a TypeConstraintViolation with the
// field type ocppType and returns false if raw is not a JSON object.
func (obj *object) child(
	path string,
	raw json.RawMessage,
	ocppType, section string,
) (*object, bool) {
	var fields map[string]json.RawMessage

	if raw[firstByte] != objectStart ||
		json.Unmarshal(raw, &fields) != nil {
		obj.dec.typeFault(path, string(raw), ocppType, obj.section)

		return nil, false
	}

	return &object{
		dec:     obj.dec,
		path:    path,
		section: sectionName(section),
		fields:  fields,
	}, true
}

// take returns the value of the field name and removes it from the fields
// that are left. It returns false if the field is missing.
func (obj *object) take(name string) (json.RawMessage, bool) {
	raw, found := obj.fields[name]
	if found {
		delete(obj.fields, name)
	}

	return raw, found
}

// finish records a FormationViolation for each field that the message
// does not define (errata v1.0, item 3.1), in the order of their names.
func (obj *object) finish() {
	for _, name := range slices.Sorted(maps.Keys(obj.fields)) {
		if obj.dec.isFull() {
			return
		}

		obj.dec.fault(
			ErrorCodeFormationViolation,
			joinPath(obj.path, name),
			string(obj.fields[name]),
			extraFieldRule,
			errata31,
		)
	}
}

// valueParser reads raw, the JSON value of the field at path of the object
// obj, as a value of type T. It records the faults it finds and returns false
// if there is one.
type valueParser[T any] func(
	obj *object,
	path string,
	raw json.RawMessage,
) (T, bool)

// required returns the value of the field name of obj, read with parse. It
// records an OccurenceConstraintViolation if the field is missing.
//
//nolint:ireturn // T is the type of the field.
func required[T any](obj *object, name string, parse valueParser[T]) T {
	raw, found := obj.take(name)
	if !found {
		obj.dec.fault(
			ErrorCodeOccurenceConstraintViolation,
			joinPath(obj.path, name), "", requiredRule, obj.section,
		)

		var zero T

		return zero
	}

	value, _ := parse(obj, joinPath(obj.path, name), raw)

	return value
}

// optional returns the value of the field name of obj, read with parse, or
// nil if the field is missing or has a fault.
func optional[T any](obj *object, name string, parse valueParser[T]) *T {
	raw, found := obj.take(name)
	if !found {
		return nil
	}

	value, ok := parse(obj, joinPath(obj.path, name), raw)
	if !ok {
		return nil
	}

	return &value
}

// jsonText returns the JSON string in raw. It records a
// TypeConstraintViolation with the field type ocppType if raw is not a
// JSON string.
func jsonText(
	obj *object,
	path string,
	raw json.RawMessage,
	ocppType string,
) (string, bool) {
	var value string

	if raw[firstByte] != quote || json.Unmarshal(raw, &value) != nil {
		obj.dec.typeFault(path, string(raw), ocppType, obj.section)

		return "", false
	}

	return value, true
}

// text returns a valueParser for a field of type Text or String: any JSON
// string.
func text(ocppType string) valueParser[string] {
	return func(obj *object, path string, raw json.RawMessage) (string, bool) {
		return jsonText(obj, path, raw, ocppType)
	}
}

// fromText returns a valueParser for a field whose JSON value is a string
// that build turns into a value of OCPP 1.6, such as a CiString, a dateTime
// or an enumeration. A string that build rejects is a
// PropertyConstraintViolation.
func fromText[T any](
	ocppType string,
	build func(string) (T, error),
) valueParser[T] {
	return func(obj *object, path string, raw json.RawMessage) (T, bool) {
		value, isText := jsonText(obj, path, raw, ocppType)
		if !isText {
			var zero T

			return zero, false
		}

		result, err := build(value)
		if err != nil {
			obj.dec.valueFaults(path, string(raw), obj.section, err)

			return result, false
		}

		return result, true
	}
}

// integer reads a field of type integer: a JSON number with no fraction
// and no exponent, as the draft-04 schemas of the core messages define it. A
// number out of the range of [types.Integer] is a PropertyConstraintViolation.
func integer(
	obj *object,
	path string,
	raw json.RawMessage,
) (types.Integer, bool) {
	return parseInteger(obj, path, raw, string(raw))
}

// wholeNumber reads a field of type integer of a message of the Security
// Whitepaper. Its schemas are draft-06, where a number with a zero fractional
// part, such as 5.0 or 5e0, is an integer too.
func wholeNumber(
	obj *object,
	path string,
	raw json.RawMessage,
) (types.Integer, bool) {
	text := string(raw)

	if first := raw[firstByte]; first == minus || isDigit(first) {
		if whole, isWhole := integerText(text); isWhole {
			text = whole
		}
	}

	return parseInteger(obj, path, raw, text)
}

// isDigit tells whether char is a decimal digit.
func isDigit(char byte) bool {
	return char >= '0' && char <= '9'
}

// parseInteger returns the integer in text. raw is the JSON value as received,
// for the faults.
func parseInteger(
	obj *object,
	path string,
	raw json.RawMessage,
	text string,
) (types.Integer, bool) {
	// ParseInt reports a number out of range before it sees a fraction.
	isWhole := !strings.ContainsAny(text, fractionMarks)

	number, parseErr := strconv.ParseInt(text, decimalBase, integerBits)
	if !isWhole ||
		(parseErr != nil && !errors.Is(parseErr, strconv.ErrRange)) {
		obj.dec.typeFault(path, string(raw), typeInteger, obj.section)

		return types.Integer{}, false
	}

	value, err := types.NewInteger(int(number))
	if parseErr != nil {
		err = &types.ValidationError{
			Field:   "",
			Type:    typeInteger,
			Value:   string(raw),
			Rule:    integerRule,
			Section: "",
			Err:     types.ErrInvalidValue,
		}
	}

	if err != nil {
		obj.dec.valueFaults(path, string(raw), obj.section, err)

		return types.Integer{}, false
	}

	return value, true
}

// list returns a valueParser for a field that is a JSON array of values
// that item reads. ocppType is the field type of the items.
func list[T any](ocppType string, item valueParser[T]) valueParser[[]T] {
	return func(obj *object, path string, raw json.RawMessage) ([]T, bool) {
		var items []json.RawMessage

		if raw[firstByte] != arrayStart ||
			json.Unmarshal(raw, &items) != nil {
			obj.dec.typeFault(path, string(raw), ocppType, obj.section)

			return nil, false
		}

		return listItems(obj, path, items, item)
	}
}

// filledList is list for a field whose schema has "minItems": 1. An empty list
// is an OccurenceConstraintViolation.
func filledList[T any](ocppType string, item valueParser[T]) valueParser[[]T] {
	parse := list(ocppType, item)

	return func(obj *object, path string, raw json.RawMessage) ([]T, bool) {
		values, isList := parse(obj, path, raw)
		if isList && len(values) == emptyLength {
			obj.dec.fault(
				ErrorCodeOccurenceConstraintViolation,
				path, string(raw), filledListRule, obj.section,
			)

			return nil, false
		}

		return values, isList
	}
}

// listItems reads the items of the list at path of obj with item. It stops when
// the error has room for no other fault.
func listItems[T any](
	obj *object,
	path string,
	items []json.RawMessage,
	item valueParser[T],
) ([]T, bool) {
	before := obj.dec.count()
	// The values take much more memory than their JSON text, so a long list
	// of empty items gets no room before its items are read.
	values := make([]T, emptyLength, min(len(items), maxFaults))

	for index, raw := range items {
		if obj.dec.isFull() {
			return nil, false
		}

		value, _ := item(obj, indexPath(path, index), raw)
		values = append(values, value)
	}

	return values, obj.dec.count() == before
}

// ciString20, ciString25, ciString50, ciString255 and ciString500 read
// the CiString types of section 7.
func ciString20() valueParser[types.CiString20Type] {
	return fromText("CiString20Type", types.NewCiString20Type)
}

func ciString25() valueParser[types.CiString25Type] {
	return fromText("CiString25Type", types.NewCiString25Type)
}

func ciString50() valueParser[types.CiString50Type] {
	return fromText("CiString50Type", types.NewCiString50Type)
}

func ciString255() valueParser[types.CiString255Type] {
	return fromText("CiString255Type", types.NewCiString255Type)
}

func ciString500() valueParser[types.CiString500Type] {
	return fromText("CiString500Type", types.NewCiString500Type)
}

// dateTime reads a field of type dateTime.
func dateTime() valueParser[types.DateTime] {
	return fromText(typeDateTime, types.NewDateTime)
}

// idToken reads a field of type IdToken: a CiString20Type (section 7.28).
func idToken() valueParser[types.IdToken] {
	return fromText("IdToken", func(value string) (types.IdToken, error) {
		token, err := types.NewCiString20Type(value)

		return types.NewIdToken(token), err
	})
}

// boolean reads a field of type boolean: the JSON literal true or false.
//
//nolint:revive // The results follow valueParser: the value, then ok.
func boolean(obj *object, path string, raw json.RawMessage) (bool, bool) {
	switch string(raw) {
	case jsonTrue:
		return true, true
	case jsonFalse:
		return false, true
	default:
		obj.dec.typeFault(path, string(raw), typeBoolean, obj.section)

		return false, false
	}
}

// decimal reads a field of type decimal: a JSON number. It writes a number
// with an exponent, such as 1.5e1, in decimal notation before it builds the
// [types.Decimal], because JSON allows an exponent and decimal notation does
// not.
func decimal(
	obj *object,
	path string,
	raw json.RawMessage,
) (types.Decimal, bool) {
	var number json.Number

	first := raw[firstByte]
	isNumber := first == minus || isDigit(first)

	if !isNumber || json.Unmarshal(raw, &number) != nil {
		obj.dec.typeFault(path, string(raw), typeDecimal, obj.section)

		return types.Decimal{}, false
	}

	value, err := types.NewDecimal(decimalNotation(string(raw)))
	if err != nil {
		obj.dec.valueFaults(path, string(raw), obj.section, err)

		return value, false
	}

	return value, true
}

// maxExponent is the largest exponent, positive or negative, that
// decimalNotation writes out. A larger exponent would take more memory than
// any decimal of OCPP 1.6 needs; decimalNotation returns such a number
// unchanged, and NewDecimal rejects it.
const maxExponent = 100

// Parts of a JSON number and of decimal notation.
const (
	exponentMark = "e"
	minusSign    = "-"
	decimalPoint = "."
	zeroDigit    = "0"
)

// The JSON literals of a boolean.
const (
	jsonTrue  = "true"
	jsonFalse = "false"
)

// decimalNotation returns number, a JSON number, in decimal notation, with
// no exponent. It returns number unchanged if it has no exponent or an
// exponent beyond maxExponent.
func decimalNotation(number string) string {
	mantissa, exponentText, found := strings.Cut(
		strings.ToLower(number), exponentMark,
	)
	if !found {
		return number
	}

	// Zero is zero with every exponent.
	if strings.Trim(mantissa, "-.0") == "" {
		return zeroDigit
	}

	exponent, err := strconv.Atoi(exponentText)
	if err != nil || exponent > maxExponent || exponent < -maxExponent {
		return number
	}

	unsigned, negative := strings.CutPrefix(mantissa, minusSign)

	sign := ""
	if negative {
		sign = minusSign
	}

	integerPart, fractionPart, _ := strings.Cut(unsigned, decimalPoint)
	digits := integerPart + fractionPart
	point := len(integerPart) + exponent

	switch {
	case point <= noDigits:
		return sign + zeroDigit + decimalPoint +
			strings.Repeat(zeroDigit, -point) + digits
	case point >= len(digits):
		return sign + digits + strings.Repeat(zeroDigit, point-len(digits))
	default:
		return sign + digits[:point] + decimalPoint + digits[point:]
	}
}
