//go:build !functional && !integration

package ocpp16j_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/evcorehq/ocpp16j"
	"github.com/evcorehq/ocpp16messages/datatransfer"
	"github.com/evcorehq/ocpp16messages/getinstalledcertificateids"
	"github.com/evcorehq/ocpp16messages/logstatusnotification"
	"github.com/evcorehq/ocpp16messages/metervalues"
	types "github.com/evcorehq/ocpp16types"
)

// A Payload of 1 MiB can have hundreds of thousands of faults. The error joins
// the first 100, in the lists and in the fields that no message has.
func TestDecodePayload_joinsAtMost100Faults(t *testing.T) {
	t.Parallel()

	const (
		open = `{"connectorId":1,"meterValue":[`
		want = 100
		many = 150
	)

	var names strings.Builder
	for number := range many {
		_, _ = fmt.Fprintf(&names, `,"x%d":1`, number)
	}

	for name, payload := range map[string]string{
		"items":  open + strings.Repeat("{},", many) + `{}]}`,
		"fields": open + `]` + names.String() + `}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := decodeErr[metervalues.Req](t, payload)
			if got := len(payloadErrors(t, err)); got != want {
				t.Errorf("the error joins %d faults, want %d", got, want)
			}
		})
	}
}

// uploaded is a LogStatusNotification.req with requestId.
func uploaded(requestId string) string {
	return `{"status":"Uploaded","requestId":` + requestId + `}`
}

// The schemas of the Security Whitepaper are draft-06: 5.0 is an integer.
func TestDecodePayload_wholeNumber(t *testing.T) {
	t.Parallel()

	const want = 50

	for _, number := range []string{"50", "50.0", "5e1", "500E-1"} {
		req, err := ocpp16j.DecodePayload[logstatusnotification.Req](
			json.RawMessage(uploaded(number)),
		)
		if err != nil {
			t.Fatalf("%s: %v", number, err)
		}

		if got := req.RequestId(); got == nil || got.Value() != want {
			t.Errorf("%s: got %v, want %d", number, got, want)
		}
	}
}

func TestDecodePayload_notWholeNumber(t *testing.T) {
	t.Parallel()

	for number, code := range map[string]ocpp16j.ErrorCode{
		"5.5":          ocpp16j.ErrorCodeTypeConstraintViolation,
		`"5"`:          ocpp16j.ErrorCodeTypeConstraintViolation,
		"2147483648.0": ocpp16j.ErrorCodePropertyConstraintViolation,
	} {
		err := decodeErr[logstatusnotification.Req](t, uploaded(number))

		fault := payloadFault(t, err, "requestId", code)
		if fault.Value != number {
			t.Errorf(errFmtGotWantQ, fault.Value, number)
		}
	}
}

// The schema of certificateHashData has "minItems": 1.
func TestDecodePayload_certificateHashDataList(t *testing.T) {
	t.Parallel()

	for list, code := range map[string]ocpp16j.ErrorCode{
		`[]`: ocpp16j.ErrorCodeOccurenceConstraintViolation,
		`1`:  ocpp16j.ErrorCodeTypeConstraintViolation,
	} {
		_ = payloadFault(
			t,
			decodeErr[getinstalledcertificateids.Conf](
				t, `{"certificateHashData":`+list+`,"status":"NotFound"}`,
			),
			"certificateHashData", code,
		)
	}
}

// encoding/json would send U+FFFD in place of each wrong byte.
func TestEncodePayload_notUTF8(t *testing.T) {
	t.Parallel()

	vendor, err := types.NewCiString255Type("v")
	if err != nil {
		t.Fatal(err)
	}

	data := "\xff\xfe"

	_, err = ocpp16j.EncodePayload(datatransfer.NewReq(
		datatransfer.ReqFields{VendorId: vendor, MessageId: nil, Data: &data},
	))
	_ = payloadFault(t, err, "data", ocpp16j.ErrorCodeFormationViolation)
}
