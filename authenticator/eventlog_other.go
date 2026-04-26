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

//go:build !windows

package authenticator

import (
	"errors"
	"time"
)

// queryEventLog is a no-op on non-Windows platforms.
func queryEventLog(_ string, _ string, _ time.Duration) ([]map[string]any, error) {
	return nil, errors.New("Windows Event Log enrichment is only available when the diagnose command runs on Windows")
}
