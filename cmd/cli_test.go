package cmd_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// binPath is built once in TestMain and exercised as a real subprocess,
// exactly as a user would invoke pashly — this avoids cross-test
// contamination from cobra's package-level flag variables, which would
// otherwise leak state between in-process Execute() calls.
var binPath string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "pashly-cli-test")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)

	binPath = filepath.Join(dir, "pashly")
	build := exec.Command("go", "build", "-o", binPath, "..")
	build.Stdout = os.Stdout
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		panic(err)
	}

	os.Exit(m.Run())
}

func run(t *testing.T, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	return runStdin(t, "", args...)
}

func runStdin(t *testing.T, stdin string, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	cmd := exec.Command(binPath, append([]string{"--sqa-opt-out"}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	exitCode = 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("running pashly: %v", err)
		}
	}
	return outBuf.String(), errBuf.String(), exitCode
}

func TestGeneratePlain(t *testing.T) {
	stdout, _, code := run(t, "generate", "-n", "3", "-l", "16")
	require.Equal(t, 0, code)
	lines := splitNonEmptyLines(stdout)
	assert.Len(t, lines, 3)
	for _, l := range lines {
		assert.Len(t, l, 16)
	}
}

func TestGenerateCustomCharset(t *testing.T) {
	stdout, _, code := run(t, "generate", "-l", "10", "--charset", `custom:ab`)
	require.Equal(t, 0, code)
	pw := splitNonEmptyLines(stdout)[0]
	for _, r := range pw {
		assert.Contains(t, "ab", string(r))
	}
}

func TestHashAndVerifyRoundtrip(t *testing.T) {
	hashOut, _, code := run(t, "hash", "--password", "correct horse battery staple", "-a", "argon2id")
	require.Equal(t, 0, code)
	encoded := splitNonEmptyLines(hashOut)[0]
	assert.Contains(t, encoded, "$argon2id$")

	_, _, code = run(t, "verify", "--hash", encoded, "--password", "correct horse battery staple")
	assert.Equal(t, 0, code)

	_, _, code = run(t, "verify", "--hash", encoded, "--password", "wrong password")
	assert.Equal(t, 1, code)
}

func TestVerifyErrorExitCode(t *testing.T) {
	_, stderr, code := run(t, "verify", "--hash", "not a valid hash", "--password", "x")
	assert.Equal(t, 2, code)
	assert.NotEmpty(t, stderr)
}

func TestHashTargetMutuallyExclusiveWithAlgorithm(t *testing.T) {
	_, stderr, code := run(t, "hash", "--password", "x", "-a", "bcrypt", "--target", "auth0")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "mutually exclusive")
}

func TestHashTargetDjangoRoundtripsThroughVerify(t *testing.T) {
	hashOut, _, code := run(t, "hash", "--password", "correct horse battery staple", "--target", "django", "--iterations", "1000")
	require.Equal(t, 0, code)
	encoded := splitNonEmptyLines(hashOut)[0]
	assert.Regexp(t, `^pbkdf2_sha256\$1000\$`, encoded)

	_, _, code = run(t, "verify", "--hash", encoded, "--password", "correct horse battery staple")
	assert.Equal(t, 0, code)
}

func TestVerifyAgainstTargetEncodedHash(t *testing.T) {
	for _, tc := range []struct {
		target string
		args   []string
	}{
		{"django", []string{"--iterations", "1000"}},
		{"auth0", []string{"--cost", "4"}},
		{"wordpress", []string{"--cost", "4"}},
	} {
		t.Run(tc.target, func(t *testing.T) {
			args := append([]string{"hash", "--password", "correct horse battery staple", "--target", tc.target}, tc.args...)
			hashOut, _, code := run(t, args...)
			require.Equal(t, 0, code)
			encoded := strings.TrimSpace(hashOut) // may be multi-line JSON (auth0/okta/keycloak)

			_, _, code = run(t, "verify", "--hash", encoded, "--password", "correct horse battery staple")
			assert.Equal(t, 0, code)

			_, _, code = run(t, "verify", "--hash", encoded, "--password", "wrong password")
			assert.Equal(t, 1, code)

			infoOut, _, code := run(t, "info", encoded)
			require.Equal(t, 0, code)
			assert.Contains(t, infoOut, "target:"+tc.target)
		})
	}
}

func TestInfoDetectsBcrypt(t *testing.T) {
	hashOut, _, code := run(t, "hash", "--password", "x", "-a", "bcrypt", "--cost", "4")
	require.Equal(t, 0, code)
	encoded := splitNonEmptyLines(hashOut)[0]

	infoOut, _, code := run(t, "info", encoded)
	require.Equal(t, 0, code)
	assert.Contains(t, infoOut, "algorithm: bcrypt")
	assert.Contains(t, infoOut, "cost: 4")
}

func TestVerifyLegacyFormats(t *testing.T) {
	for _, tc := range []struct {
		name     string
		hash     string
		password string
	}{
		{"md5-crypt", "$1$saltsalt$//251epTQaKpm7/bnAD.Z.", "mypassword"},
		{"phpass", "$P$616oJgEUyLNuWon9U5H4XwjiWXpPji/", "correct horse battery staple"},
		{"sha256-crypt", "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5", "Hello world!"},
		{
			"sha512-crypt",
			"$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
			"Hello world!",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, code := run(t, "verify", "--hash", tc.hash, "--password", tc.password)
			assert.Equal(t, 0, code)

			_, _, code = run(t, "verify", "--hash", tc.hash, "--password", "wrong password")
			assert.Equal(t, 1, code)

			infoOut, _, code := run(t, "info", tc.hash)
			require.Equal(t, 0, code)
			assert.Contains(t, infoOut, "algorithm: "+tc.name)
			assert.Contains(t, infoOut, "legacy")
		})
	}
}

func TestHashRejectsLegacyAlgorithms(t *testing.T) {
	for _, id := range []string{"md5-crypt", "phpass", "sha256-crypt", "sha512-crypt"} {
		t.Run(id, func(t *testing.T) {
			_, stderr, code := run(t, "hash", "--password", "x", "-a", id)
			assert.Equal(t, 2, code)
			assert.Contains(t, stderr, "verify/info only")
		})
	}
}

func TestPasswordInputMutualExclusivity(t *testing.T) {
	_, stderr, code := run(t, "hash", "--password", "x", "--stdin")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "mutually exclusive")
}

func splitNonEmptyLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '\n' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}

func TestVerifyWordpress68Hash(t *testing.T) {
	// Produced by WordPress 6.8's wp_hash_password() code path (PHP 8.3).
	const encoded = "$wp$2y$04$CJbTd7D7r3NEIEQhv9x0zuuZ.dw.4ZT4whKecDlb0xsd8KKVydw2K"

	_, stderr, code := run(t, "verify", "--hash", encoded, "--password", "correct horse battery staple")
	assert.Equal(t, 0, code, stderr)

	_, _, code = run(t, "verify", "--hash", encoded, "--password", "wrong")
	assert.Equal(t, 1, code)
}

func TestVerifyMalformedArgon2ExitsWithError(t *testing.T) {
	for _, encoded := range []string{
		"$argon2id$v=19$m=8,t=0,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
		"$argon2id$v=19$m=8,t=1,p=0$c2FsdHNhbHQ$aGFzaGhhc2g",
	} {
		_, stderr, code := run(t, "verify", "--hash", encoded, "--password", "x")
		assert.Equal(t, 2, code, stderr)
		assert.NotContains(t, stderr, "panic")
	}
}

func TestVerifyDetectsOktaBcryptPayload(t *testing.T) {
	payload := `{"algorithm":"BCRYPT","workFactor":5,"salt":"CCCCCCCCCCCCCCCCCCCCC.","value":"E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"}`

	_, stderr, code := run(t, "verify", "--hash", payload, "--password", "U*U")
	assert.Equal(t, 0, code, stderr)

	_, _, code = run(t, "verify", "--hash", payload, "--password", "wrong")
	assert.Equal(t, 1, code)
}

func TestInfoShowsArgon2Version(t *testing.T) {
	hashOut, _, code := run(t, "hash", "--password", "pw", "-a", "argon2id")
	require.Equal(t, 0, code)
	stdout, _, code := run(t, "info", splitNonEmptyLines(hashOut)[0])
	require.Equal(t, 0, code)
	assert.Contains(t, stdout, "version: 19")
}

func TestInfoRejectsArgon2OldVersion(t *testing.T) {
	_, stderr, code := run(t, "info", "$argon2id$v=16$m=8,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2g")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "unsupported argon2 version")
}

func TestHashRejectsBadTuningFlags(t *testing.T) {
	cases := map[string]struct {
		args []string
		want string
	}{
		"bcrypt cost too low":             {[]string{"-a", "bcrypt", "--cost", "1"}, "bcrypt cost must be between 4 and 31"},
		"bcrypt cost too high":            {[]string{"-a", "bcrypt", "--cost", "32"}, "bcrypt cost must be between 4 and 31"},
		"explicit zero":                   {[]string{"-a", "bcrypt", "--cost", "0"}, "--cost must be at least 1"},
		"negative":                        {[]string{"-a", "pbkdf2-sha256", "--iterations", "-5"}, "--iterations must be at least 1"},
		"scrypt ln overflow":              {[]string{"-a", "scrypt", "--iterations", "64"}, "log2(N)"},
		"scrypt ln too memory-hungry":     {[]string{"-a", "scrypt", "--iterations", "31"}, "bytes of memory"},
		"argon2 parallelism > 255":        {[]string{"-a", "argon2id", "--parallelism", "256"}, "parallelism must be between 1 and 255"},
		"argon2 memory overflow":          {[]string{"-a", "argon2id", "--memory", "4294967297"}, "too large"},
		"salt length too large":           {[]string{"-a", "argon2id", "--salt-length", "99999999999"}, "--salt-length must be at most"},
		"memory with bcrypt":              {[]string{"-a", "bcrypt", "--memory", "99"}, "--memory does not apply to bcrypt"},
		"parallelism with pbkdf2":         {[]string{"-a", "pbkdf2-sha256", "--parallelism", "4"}, "--parallelism does not apply to pbkdf2-sha256"},
		"salt-length with bcrypt":         {[]string{"-a", "bcrypt", "--salt-length", "8"}, "--salt-length does not apply to bcrypt"},
		"cost with target":                {[]string{"--target", "django", "--cost", "10"}, "--cost does not apply to pbkdf2-sha256"},
		"iterations with a bcrypt target": {[]string{"--target", "auth0", "--iterations", "10"}, "--iterations does not apply to bcrypt"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			args := append([]string{"hash", "--password", "x"}, c.args...)
			stdout, stderr, code := run(t, args...)
			assert.Equal(t, 2, code)
			assert.Empty(t, strings.TrimSpace(stdout))
			assert.Contains(t, stderr, c.want)
		})
	}
}

func TestHashAcceptsApplicableTuningFlags(t *testing.T) {
	for _, args := range [][]string{
		{"-a", "bcrypt", "--cost", "4"},
		{"-a", "scrypt", "--iterations", "10", "--parallelism", "2"},
		{"-a", "argon2id", "--iterations", "1", "--memory", "64", "--parallelism", "2", "--salt-length", "8", "--key-length", "16"},
		{"-a", "pbkdf2-sha256", "--iterations", "1000", "--salt-length", "8", "--key-length", "16"},
	} {
		_, stderr, code := run(t, append([]string{"hash", "--password", "x"}, args...)...)
		assert.Equal(t, 0, code, "%v: %s", args, stderr)
	}
}

func TestInfoTrimsArgument(t *testing.T) {
	hashOut, _, code := run(t, "hash", "--password", "pw", "-a", "pbkdf2-sha256", "--iterations", "1000")
	require.Equal(t, 0, code)
	encoded := splitNonEmptyLines(hashOut)[0]

	stdout, stderr, code := run(t, "info", " "+encoded+" \n")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "pbkdf2-sha256")
}

func TestInfoHashSources(t *testing.T) {
	hashOut, _, code := run(t, "hash", "--password", "pw", "-a", "pbkdf2-sha256", "--iterations", "1000")
	require.Equal(t, 0, code)
	encoded := splitNonEmptyLines(hashOut)[0]

	file := filepath.Join(t.TempDir(), "user.hash")
	require.NoError(t, os.WriteFile(file, []byte(encoded+"\n"), 0o600))

	stdout, stderr, code := run(t, "info", "--hash-file", file)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "iterations: 1000")

	for _, args := range [][]string{{"info", "--stdin"}, {"info", "-"}} {
		stdout, stderr, code = runStdin(t, encoded+"\n", args...)
		require.Equal(t, 0, code, "%v: %s", args, stderr)
		assert.Contains(t, stdout, "iterations: 1000")
	}
}

func TestInfoReadsMultiLineJSONFromStdin(t *testing.T) {
	hashOut, _, code := run(t, "hash", "--password", "pw", "--target", "keycloak", "--iterations", "1000")
	require.Equal(t, 0, code)
	require.Contains(t, hashOut, "\n  ", "keycloak output should be multi-line JSON")

	stdout, stderr, code := runStdin(t, hashOut, "info", "--stdin")
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "target:keycloak")
	assert.Contains(t, stdout, "iterations: 1000")

	file := filepath.Join(t.TempDir(), "keycloak.json")
	require.NoError(t, os.WriteFile(file, []byte(hashOut), 0o600))
	stdout, stderr, code = run(t, "info", "--hash-file", file)
	require.Equal(t, 0, code, stderr)
	assert.Contains(t, stdout, "target:keycloak")
}

func TestInfoHashSourceErrors(t *testing.T) {
	_, stderr, code := run(t, "info")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "is required")

	_, stderr, code = runStdin(t, "x", "info", "--stdin", "--hash-file", "x")
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "mutually exclusive")

	_, stderr, code = run(t, "info", "--hash-file", filepath.Join(t.TempDir(), "missing"))
	assert.Equal(t, 2, code)
	assert.Contains(t, stderr, "reading hash file")
}
