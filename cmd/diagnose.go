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

package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/urfave/cli/v2"

	"github.com/sftpgo/sftpgo-plugin-auth/authenticator"
)

var (
	diagTestUser     string
	diagTestPassword string
	diagJSON         bool
	diagEventLog     bool
	diagEventLogHost string
)

var diagnoseCmd = &cli.Command{
	Name:  "diagnose",
	Usage: "Run an LDAP/AD configuration end-to-end and print exactly what succeeded, what failed, and why. Does not require SFTPGo.",
	Description: `Runs the same auth pipeline that 'serve' would run (DNS -> TCP -> TLS -> ldap dial -> STARTTLS -> service bind -> rootDSE -> search -> user bind -> sftpgo user payload), but as a one-shot CLI invocation against any combination of flags or a config file. Each step prints status, timing, and a hint when something fails. AD bind failures are decoded to their sub-code (e.g. 775 = account locked).

Examples:
  sftpgo-plugin-auth diagnose --ldap-url ldaps://dc.corp.local --ldap-base-dn dc=corp,dc=local --ldap-bind-dn 'cn=svc,dc=corp,dc=local' --ldap-password ... --test-user alice --test-password ...
  sftpgo-plugin-auth diagnose --config-file /etc/sftpgo/auth.json --test-user alice --test-password ...`,
	Flags: append(diagnoseFlags(), serveFlagsForDiagnose()...),
	Action: func(ctx *cli.Context) error {
		configs, err := buildDiagnoseConfigs()
		if err != nil {
			return err
		}
		opts := authenticator.DiagnoseOptions{
			Configs:       configs,
			TestUser:      diagTestUser,
			TestPassword:  diagTestPassword,
			Writer:        os.Stdout,
			JSON:          diagJSON,
			EventLogQuery: diagEventLog,
			EventLogHost:  diagEventLogHost,
		}
		report, err := authenticator.Run(context.Background(), opts)
		if err != nil {
			return err
		}
		if report.Failed {
			// Non-zero exit so scripting can detect failure, but we already
			// printed the report; cli.Exit avoids urfave printing the error
			// after the report.
			return cli.Exit("", 1)
		}
		return nil
	},
}

func diagnoseFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{
			Name:        "test-user",
			Usage:       "Username to simulate authenticating. The diagnose flow searches for this user; if --test-password is also set, it attempts a real bind as that user.",
			Destination: &diagTestUser,
			EnvVars:     []string{envPrefix + "DIAGNOSE_TEST_USER"},
		},
		&cli.StringFlag{
			Name:        "test-password",
			Usage:       "Password for --test-user. Required to exercise the user-bind step (which is where AD sub-codes like 'account locked' surface).",
			Destination: &diagTestPassword,
			EnvVars:     []string{envPrefix + "DIAGNOSE_TEST_PASSWORD"},
		},
		&cli.BoolFlag{
			Name:        "json",
			Usage:       "Emit the full report as JSON instead of human-readable text. Useful for scripting.",
			Destination: &diagJSON,
		},
		&cli.BoolFlag{
			Name:        "diagnose-eventlog",
			Usage:       "On Windows, also pull recent Security log entries (4625/4768/4771/4776) for the test user when a bind fails. Requires admin/elevated privileges and is most useful when the plugin runs on the domain controller.",
			Destination: &diagEventLog,
		},
		&cli.StringFlag{
			Name:        "diagnose-eventlog-host",
			Usage:       "Host to read the Windows Security log from. Empty/localhost means the local machine. Set this only if you have rights to read the Security log on a remote DC.",
			Destination: &diagEventLogHost,
		},
	}
}

// serveFlagsForDiagnose returns flag definitions matching the serve command's
// LDAP-related flags, but with their Destination pointing at the same package
// vars serve uses. We include only the flags that affect diagnostics.
func serveFlagsForDiagnose() []cli.Flag {
	return []cli.Flag{
		&cli.StringSliceFlag{
			Name:        "ldap-url",
			Usage:       "LDAP url(s), e.g ldap://192.168.1.5:389 or ldaps://192.168.1.5:636",
			Destination: &ldapURL,
			EnvVars:     []string{envPrefix + "LDAP_URL"},
		},
		&cli.StringFlag{
			Name:        "ldap-base-dn",
			Usage:       "Base DN, e.g dc=corp,dc=local",
			Destination: &ldapBaseDN,
			EnvVars:     []string{envPrefix + "LDAP_BASE_DN"},
		},
		&cli.StringFlag{
			Name:        "ldap-bind-dn",
			Usage:       "Bind DN for the service account",
			Destination: &ldapUsername,
			EnvVars:     []string{envPrefix + "LDAP_USERNAME", envPrefix + "LDAP_BIND_DN"},
		},
		&cli.StringFlag{
			Name:        "ldap-password",
			Usage:       "Password for the bind DN. Empty attempts an anonymous bind.",
			Destination: &ldapPassword,
			EnvVars:     []string{envPrefix + "LDAP_PASSWORD"},
		},
		&cli.StringFlag{
			Name:        "ldap-search-query",
			Usage:       "LDAP search filter; %username% is replaced with the test user.",
			Destination: &ldapSearchQuery,
			Value:       defaultSearchQuery,
			DefaultText: defaultSearchQuery,
			EnvVars:     []string{envPrefix + "LDAP_SEARCH_QUERY"},
		},
		&cli.StringSliceFlag{
			Name:        "ldap-group-attributes",
			Usage:       "LDAP attributes containing group memberships",
			Destination: &ldapGroupAttributes,
			Value:       &defaultGroupAttributes,
			DefaultText: "memberOf",
			EnvVars:     []string{envPrefix + "LDAP_GROUP_ATTRIBUTES"},
		},
		&cli.StringFlag{
			Name:        "primary-group-prefix",
			Destination: &primaryGroupPrefix,
			EnvVars:     []string{envPrefix + "PRIMARY_GROUP_PREFIX"},
		},
		&cli.StringFlag{
			Name:        "secondary-group-prefix",
			Destination: &secondaryGroupPrefix,
			EnvVars:     []string{envPrefix + "SECONDARY_GROUP_PREFIX"},
		},
		&cli.StringFlag{
			Name:        "membership-group-prefix",
			Destination: &membershipGroupPrefix,
			EnvVars:     []string{envPrefix + "MEMBERSHIP_GROUP_PREFIX"},
		},
		&cli.BoolFlag{
			Name:        "require-groups",
			Destination: &requireGroupMembership,
			EnvVars:     []string{envPrefix + "REQUIRE_GROUPS"},
		},
		&cli.IntFlag{
			Name:        "user-requirements",
			Destination: &sftpgoUserRequirements,
			EnvVars:     []string{envPrefix + "USER_REQUIREMENTS"},
		},
		&cli.IntFlag{
			Name:        "starttls",
			Usage:       "Enable STARTTLS on a plain LDAP connection (1 = on)",
			Destination: &startTLS,
			EnvVars:     []string{envPrefix + "STARTTLS"},
		},
		&cli.IntFlag{
			Name:        "skip-tls-verify",
			Usage:       "If 1, accept any TLS certificate. Use only for testing.",
			Destination: &skipTLSVerify,
			EnvVars:     []string{envPrefix + "SKIP_TLS_VERIFY"},
		},
		&cli.StringSliceFlag{
			Name:        "ca-certificates",
			Usage:       "Absolute paths to extra CA certificates to trust",
			Destination: &caCertificates,
			EnvVars:     []string{envPrefix + "CA_CERTIFICATES"},
		},
		&cli.StringFlag{
			Name:        "users-base-dir",
			Destination: &usersBaseDir,
			EnvVars:     []string{envPrefix + "USERS_BASE_DIR"},
		},
		&cli.StringFlag{
			Name:        "config-file",
			Usage:       "Path to a multi-backend JSON config file. If set, all other flags except --test-user/--test-password/--json are ignored.",
			Destination: &configFile,
			EnvVars:     []string{envPrefix + "CONFIG_FILE"},
		},
	}
}

func buildDiagnoseConfigs() ([]authenticator.Config, error) {
	if configFile != "" {
		configs, err := authenticator.LoadConfigFile(configFile)
		if err != nil {
			return nil, err
		}
		return configs, nil
	}
	urls := ldapURL.Value()
	if len(urls) == 0 {
		return nil, errors.New("provide --ldap-url, set " + envPrefix + "LDAP_URL, or use --config-file")
	}
	c := authenticator.Config{
		DialURLs:               urls,
		BaseDN:                 strings.TrimSpace(ldapBaseDN),
		Username:               ldapUsername,
		Password:               ldapPassword,
		StartTLS:               startTLS,
		SkipTLSVerify:          skipTLSVerify == 1,
		CACertificates:         caCertificates.Value(),
		BaseDir:                usersBaseDir,
		SearchQuery:            ldapSearchQuery,
		GroupAttributes:        ldapGroupAttributes.Value(),
		PrimaryGroupPrefix:     primaryGroupPrefix,
		SecondaryGroupPrefix:   secondaryGroupPrefix,
		MembershipGroupPrefix:  membershipGroupPrefix,
		RequireGroups:          requireGroupMembership,
		SFTPGoUserRequirements: sftpgoUserRequirements,
	}
	return []authenticator.Config{c}, nil
}

// guard against unused-import complaints in case fmt isn't used elsewhere in
// this file later; keep here for diagnostic format helpers if added.
var _ = fmt.Sprintf
