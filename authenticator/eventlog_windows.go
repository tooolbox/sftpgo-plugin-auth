// Copyright (C) 2023 Nicola Murino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

//go:build windows

package authenticator

import (
	"context"
	"encoding/xml"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// queryEventLog reads recent Windows Security log entries that correspond to
// the failed-auth events most relevant to LDAP/AD bind failures:
//
//	4625 - logon failure
//	4768 - Kerberos AS request (TGT)
//	4771 - Kerberos pre-auth failed
//	4776 - NTLM authentication
//
// host: empty or "localhost"/"127.0.0.1" => local log; otherwise remote (the
// caller must have rights). user: filters events that name this account.
// window: how far back to look.
//
// Returns one map per matching event with the salient fields extracted.
//
// We shell out to wevtutil because it ships with every Windows install, the
// XPath syntax is documented, and pulling EVT_VARIANT records via syscall
// would require golang.org/x/sys plumbing we don't otherwise need.
func queryEventLog(host string, user string, window time.Duration) ([]map[string]any, error) {
	if window <= 0 {
		window = 5 * time.Minute
	}
	// XPath: events from "Security" with one of the IDs, in the last N
	// milliseconds. Wevtutil expects integer ms.
	ms := int64(window / time.Millisecond)
	xpath := fmt.Sprintf("*[System[(EventID=4625 or EventID=4768 or EventID=4771 or EventID=4776) and TimeCreated[timediff(@SystemTime) <= %d]]]", ms)

	args := []string{"qe", "Security", "/q:" + xpath, "/c:50", "/rd:true", "/f:xml"}
	if host != "" && host != "localhost" && host != "127.0.0.1" {
		args = append(args, "/r:"+host)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "wevtutil", args...).Output()
	if err != nil {
		return nil, fmt.Errorf("wevtutil failed (need admin/elevated for Security log; on a non-DC the log won't have AD auth events): %w", err)
	}

	// wevtutil emits a sequence of <Event>...</Event> elements without a
	// surrounding root, so we wrap before unmarshalling.
	wrapped := "<Events>" + string(out) + "</Events>"
	var parsed struct {
		Events []rawEvent `xml:"Event"`
	}
	if err := xml.Unmarshal([]byte(wrapped), &parsed); err != nil {
		return nil, fmt.Errorf("parse wevtutil xml: %w", err)
	}

	var results []map[string]any
	for _, ev := range parsed.Events {
		if user != "" && !eventMentions(ev, user) {
			continue
		}
		results = append(results, ev.toMap())
	}
	return results, nil
}

type rawEvent struct {
	System struct {
		EventID     string `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		Computer string `xml:"Computer"`
		Channel  string `xml:"Channel"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

func (e rawEvent) toMap() map[string]any {
	data := map[string]string{}
	for _, d := range e.EventData.Data {
		data[d.Name] = d.Value
	}
	out := map[string]any{
		"event_id":   e.System.EventID,
		"time":       e.System.TimeCreated.SystemTime,
		"computer":   e.System.Computer,
		"channel":    e.System.Channel,
		"event_data": data,
	}
	if status, ok := data["Status"]; ok {
		out["status"] = status
		out["status_meaning"] = ntStatusMeaning(status)
	}
	if sub, ok := data["SubStatus"]; ok {
		out["sub_status"] = sub
		out["sub_status_meaning"] = ntStatusMeaning(sub)
	}
	if reason, ok := data["FailureReason"]; ok {
		out["failure_reason"] = reason
	}
	return out
}

func eventMentions(ev rawEvent, user string) bool {
	user = strings.ToLower(user)
	for _, d := range ev.EventData.Data {
		if strings.Contains(strings.ToLower(d.Value), user) {
			return true
		}
	}
	return false
}

// ntStatusMeaning maps the most common NTSTATUS codes seen in 4625/4776 events
// to a human label. Hex string in, label out.
func ntStatusMeaning(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "0x")
	switch s {
	case "c0000064":
		return "user does not exist"
	case "c000006a":
		return "wrong password"
	case "c000006d":
		return "logon failure (generic)"
	case "c000006e":
		return "account restriction (e.g. logon hours)"
	case "c000006f":
		return "outside permitted logon hours"
	case "c0000070":
		return "workstation restriction"
	case "c0000071":
		return "password expired"
	case "c0000072":
		return "account disabled"
	case "c000015b":
		return "logon type not granted"
	case "c0000133":
		return "clocks out of sync (Kerberos)"
	case "c0000193":
		return "account expired"
	case "c0000224":
		return "must change password"
	case "c0000234":
		return "account locked out"
	case "c0000371":
		return "no local accounts allowed"
	}
	return ""
}
