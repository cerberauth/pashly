package cmd

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/cerberauth/pashly/internal/hash"
	"github.com/spf13/cobra"
)

var (
	infoFormat    string
	infoAlgorithm string
	infoHashFile  string
	infoStdin     bool
)

var infoCmd = &cobra.Command{
	Use:   "info [hash]",
	Short: "Detect the algorithm, encoding, and parameters of a hash",
	Long: `Detect the algorithm, encoding, and parameters of a hash.

The hash is read from the positional argument, from --hash-file, or from
stdin (--stdin, or "-" as the argument). Prefer --hash-file or stdin for
multi-line JSON targets (auth0, okta, keycloak) and to keep the hash out of
shell history and process listings.`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		encoded, err := readInfoHash(args)
		if err != nil {
			return err
		}
		resolved, err := resolveHash(encoded, infoAlgorithm)
		if err != nil {
			return err
		}
		recordResolved(cmd.Context(), resolved, infoAlgorithm)
		return printInfo(resolved.label, resolved.algo.ID(), resolved.result, infoFormat)
	},
}

// encodingLabel describes each algorithm's canonical string encoding for
// `info` output.
const encodingPHCPbkdf2 = "PHC-style (pashly convention)"

var encodingLabel = map[string]string{
	hash.IDBcrypt:       "bcrypt native ($2a$/$2b$/$2y$)",
	hash.IDArgon2id:     "PHC string format",
	hash.IDArgon2i:      "PHC string format",
	hash.IDScrypt:       "PHC-style (pashly convention)",
	hash.IDPbkdf2Sha1:   encodingPHCPbkdf2,
	hash.IDPbkdf2Sha256: encodingPHCPbkdf2,
	hash.IDPbkdf2Sha512: encodingPHCPbkdf2,
	hash.IDMD5Crypt:     "legacy md5crypt ($1$)",
	hash.IDPhpass:       "legacy phpass portable hash ($P$/$H$)",
	hash.IDSha256Crypt:  "legacy sha256-crypt ($5$)",
	hash.IDSha512Crypt:  "legacy sha512-crypt ($6$)",
}

func printInfo(label, algorithmID string, r hash.Result, format string) error {
	params := paramsToMap(algorithmID, r.Params)
	encoding := encodingLabel[algorithmID]
	if label != algorithmID {
		encoding = fmt.Sprintf("%s (underlying algorithm: %s)", encoding, algorithmID)
	}

	switch format {
	case "", "plain":
		fmt.Printf("algorithm: %s\n", label)
		fmt.Printf("encoding:  %s\n", encoding)
		keys := make([]string, 0, len(params))
		for k := range params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("%s: %v\n", k, params[k])
		}
		return nil

	case formatJSON:
		return printJSON(map[string]any{
			"algorithm": label,
			"encoding":  encoding,
			"params":    params,
		})

	default:
		return fmt.Errorf("unknown --format %q (expected plain or json)", format)
	}
}

func paramsToMap(algorithmID string, p hash.Params) map[string]any {
	out := map[string]any{}
	switch algorithmID {
	case hash.IDBcrypt:
		out["cost"] = p.Cost
	case hash.IDScrypt:
		out["N"] = p.N
		out["r"] = p.R
		out["p"] = p.P
	case hash.IDArgon2id, hash.IDArgon2i:
		out["version"] = hash.Argon2Version
		out["memory"] = p.Memory
		out["time"] = p.Time
		out["parallelism"] = p.Parallelism
	case hash.IDPbkdf2Sha1, hash.IDPbkdf2Sha256, hash.IDPbkdf2Sha512:
		out["iterations"] = p.Iterations
	case hash.IDPhpass, hash.IDSha256Crypt, hash.IDSha512Crypt:
		out["iterations"] = p.Iterations
	}
	if p.SaltLength > 0 {
		out["salt_length"] = p.SaltLength
	}
	if p.KeyLength > 0 {
		out["key_length"] = p.KeyLength
	}
	return out
}

// readInfoHash resolves exactly one of the positional argument, --hash-file
// or stdin (--stdin, or "-" as the argument) into a hash, with surrounding
// whitespace trimmed. Stdin is read in full so multi-line JSON works.
func readInfoHash(args []string) (string, error) {
	fromStdin := infoStdin || (len(args) == 1 && args[0] == "-")
	positional := len(args) == 1 && args[0] != "-"

	set := 0
	for _, b := range []bool{positional, infoHashFile != "", fromStdin} {
		if b {
			set++
		}
	}
	if set == 0 {
		return "", fmt.Errorf("one of a hash argument, --hash-file, or --stdin is required")
	}
	if set > 1 {
		return "", fmt.Errorf("the hash argument, --hash-file, and --stdin are mutually exclusive")
	}

	switch {
	case positional:
		return strings.TrimSpace(args[0]), nil
	case infoHashFile != "":
		data, err := os.ReadFile(infoHashFile)
		if err != nil {
			return "", fmt.Errorf("reading hash file: %w", err)
		}
		return strings.TrimSpace(string(data)), nil
	default:
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", fmt.Errorf("reading hash from stdin: %w", err)
		}
		return strings.TrimSpace(string(data)), nil
	}
}

func init() {
	infoCmd.Flags().StringVar(&infoFormat, "format", "plain", "output format: plain | json")
	infoCmd.Flags().StringVar(&infoAlgorithm, "algorithm", "", "override algorithm/target auto-detection")
	infoCmd.Flags().StringVar(&infoHashFile, "hash-file", "", "read hash to inspect from file")
	infoCmd.Flags().BoolVar(&infoStdin, "stdin", false, "read hash to inspect from stdin")
}
