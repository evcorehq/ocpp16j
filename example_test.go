//go:build !functional && !integration

package ocpp16j_test

import (
	"encoding/json"
	"fmt"

	"github.com/evcorehq/ocpp16j"
	"github.com/evcorehq/ocpp16messages/bootnotification"
	types "github.com/evcorehq/ocpp16types"
)

// Example answers a message as a Central System does. It reads the Call of a
// Charge Point, decodes its Payload into a checked message, builds the
// answer and writes the CallResult that goes back.
//
//nolint:cyclop,revive // pkg.go.dev shows only this function, so it has every step.
func Example() {
	frame := []byte(`[2, "19223201", "BootNotification",` +
		` {"chargePointVendor": "VendorX",` +
		` "chargePointModel": "SingleSocketCharger"}]`)

	message, err := ocpp16j.Parse(frame)
	if err != nil {
		fmt.Println(err)

		return
	}

	call, isCall := message.(ocpp16j.Call)
	if !isCall || call.Action() != ocpp16j.ActionBootNotification {
		return
	}

	request, err := ocpp16j.DecodePayload[bootnotification.Req](call.Payload())
	if err != nil {
		fmt.Println(err)

		return
	}

	fmt.Println(call.Action(), "from a", request.ChargePointModel())

	currentTime, err := types.NewDateTime("2026-12-28T10:00:00Z")
	if err != nil {
		fmt.Println(err)

		return
	}

	const heartbeatSeconds = 300

	interval, err := types.NewInteger(heartbeatSeconds)
	if err != nil {
		fmt.Println(err)

		return
	}

	response, err := bootnotification.NewConf(bootnotification.ConfFields{
		CurrentTime: currentTime,
		Interval:    interval,
		Status:      types.RegistrationStatusAccepted,
	})
	if err != nil {
		fmt.Println(err)

		return
	}

	payload, err := ocpp16j.EncodePayload(response)
	if err != nil {
		fmt.Println(err)

		return
	}

	result, err := ocpp16j.NewCallResult(call.UniqueId(), payload)
	if err != nil {
		fmt.Println(err)

		return
	}

	answer, err := json.Marshal(result)
	if err != nil {
		fmt.Println(err)

		return
	}

	fmt.Println(string(answer))
	// Output:
	// BootNotification from a SingleSocketCharger
	// [3,"19223201",{"currentTime":"2026-12-28T10:00:00Z","interval":300,"status":"Accepted"}]
}
