package cmd

import (
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/cerberauth/pashly/internal/hash"
	"github.com/cerberauth/pashly/internal/target"
	"github.com/spf13/cobra"
)

var (
	hashAlgorithm  string
	hashTarget     string
	hashCost       int
	hashIterations int
	hashMemory     int
	hashParallel   int
	hashSaltLength int
	hashKeyLength  int
	hashFormat     string

	hashPasswordFlags passwordInputFlags
)

var hashCmd = &cobra.Command{
	Use:   "hash",
	Short: "Hash a password",
	RunE: func(cmd *cobra.Command, args []string) error {
		if hashTarget != "" && cmd.Flags().Changed("algorithm") {
			return fmt.Errorf("--algorithm and --target are mutually exclusive; --target already selects the platform's algorithm")
		}
		algorithmID := hashAlgorithm
		if hashTarget != "" {
			adapter, err := target.Get(hashTarget)
			if err != nil {
				return err
			}
			algorithmID = adapter.AlgorithmID()
		}
		if algorithmID == "" {
			algorithmID = hash.IDArgon2id
		}
		if err := validateTuningFlags(cmd, algorithmID); err != nil {
			return err
		}

		password, err := readPassword(hashPasswordFlags)
		if err != nil {
			return err
		}

		var encoded string

		if hashTarget != "" {
			adapter, err := target.Get(hashTarget)
			if err != nil {
				return err
			}
			params := paramsForAlgorithm(algorithmID, rawParams()).WithDefaults(adapter.DefaultParams())

			hashStart := time.Now()
			result, err := adapter.Hash(password, params)
			if err != nil {
				return err
			}
			hashDuration.Record(cmd.Context(), time.Since(hashStart), algorithmLabel(algorithmID), targetLabel(hashTarget))
			if encoded, err = adapter.Encode(result); err != nil {
				return err
			}
		} else {
			algo, err := hash.Get(algorithmID)
			if err != nil {
				return err
			}
			if algo.LegacyOnly() {
				return fmt.Errorf("%s: %w", algorithmID, hash.ErrLegacyHashTarget)
			}
			params := paramsForAlgorithm(algorithmID, rawParams()).WithDefaults(algo.DefaultParams())

			hashStart := time.Now()
			result, err := algo.Hash(password, params)
			if err != nil {
				return err
			}
			hashDuration.Record(cmd.Context(), time.Since(hashStart), algorithmLabel(algorithmID), "none")
			if encoded, err = algo.Encode(result); err != nil {
				return err
			}
		}

		return printHashResult(algorithmID, encoded, hashFormat)
	},
}

// Names of the tuning flags.
const (
	flagCost        = "cost"
	flagIterations  = "iterations"
	flagMemory      = "memory"
	flagParallelism = "parallelism"
	flagSaltLength  = "salt-length"
	flagKeyLength   = "key-length"
)

// maxLength bounds --salt-length and --key-length; it is far above any
// real salt or key, and stops a typo from allocating gigabytes.
const maxLength = 1024

// flagApplicability lists, per algorithm, which tuning flags it reads.
var flagApplicability = map[string][]string{
	hash.IDBcrypt:       {flagCost},
	hash.IDScrypt:       {flagIterations, flagParallelism, flagSaltLength, flagKeyLength},
	hash.IDArgon2id:     {flagIterations, flagMemory, flagParallelism, flagSaltLength, flagKeyLength},
	hash.IDArgon2i:      {flagIterations, flagMemory, flagParallelism, flagSaltLength, flagKeyLength},
	hash.IDPbkdf2Sha1:   {flagIterations, flagSaltLength, flagKeyLength},
	hash.IDPbkdf2Sha256: {flagIterations, flagSaltLength, flagKeyLength},
	hash.IDPbkdf2Sha512: {flagIterations, flagSaltLength, flagKeyLength},
}

// validateTuningFlags rejects tuning flags that were set explicitly but do
// not apply to the selected algorithm, or whose value is out of range. It
// runs before any conversion to the narrower Params field types, so none of
// those conversions can wrap.
func validateTuningFlags(cmd *cobra.Command, algorithmID string) error {
	flags := []struct {
		name  string
		value int
	}{
		{flagCost, hashCost},
		{flagIterations, hashIterations},
		{flagMemory, hashMemory},
		{flagParallelism, hashParallel},
		{flagSaltLength, hashSaltLength},
		{flagKeyLength, hashKeyLength},
	}
	for _, f := range flags {
		if !cmd.Flags().Changed(f.name) {
			continue
		}
		if !slices.Contains(flagApplicability[algorithmID], f.name) {
			return fmt.Errorf("--%s does not apply to %s", f.name, algorithmID)
		}
		switch {
		case f.value < 1:
			return fmt.Errorf("--%s must be at least 1, got %d", f.name, f.value)
		case f.name == flagIterations && algorithmID == hash.IDScrypt && f.value > hash.ScryptMaxLn:
			return fmt.Errorf("--iterations is log2(N) for scrypt and must be between 1 and %d, got %d", hash.ScryptMaxLn, f.value)
		case (f.name == flagSaltLength || f.name == flagKeyLength) && f.value > maxLength:
			return fmt.Errorf("--%s must be at most %d, got %d", f.name, maxLength, f.value)
		case f.value > math.MaxInt32:
			return fmt.Errorf("--%s is too large, got %d", f.name, f.value)
		}
	}
	return nil
}

// rawParams reflects the user's raw CLI flags before algorithm-specific
// reinterpretation; --iterations is deliberately left in its own field
// here and only mapped onto N/Time/Iterations by paramsForAlgorithm, since
// its meaning (scrypt log2(N) / argon2 time cost / pbkdf2 iteration count)
// depends on which algorithm is selected.
// rawParams is only reached after validateTuningFlags has bounded the flag
// values, so these int -> uint32 conversions cannot wrap.
func rawParams() hash.Params {
	return hash.Params{
		Cost:        hashCost,
		Parallelism: uint32(hashParallel), // #nosec G115 -- bounded by validateTuningFlags
		SaltLength:  hashSaltLength,
		KeyLength:   hashKeyLength,
	}
}

// paramsForAlgorithm maps the shared --iterations flag onto the field the
// given algorithm actually reads.
func paramsForAlgorithm(algorithmID string, p hash.Params) hash.Params {
	switch algorithmID {
	case hash.IDScrypt:
		if hashIterations > 0 {
			p.N = 1 << hashIterations
		}
		if hashParallel > 0 {
			p.P = hashParallel
		}
	case hash.IDArgon2id, hash.IDArgon2i:
		if hashIterations > 0 {
			p.Time = uint32(hashIterations) // #nosec G115 -- bounded by validateTuningFlags
		}
		if hashMemory > 0 {
			p.Memory = uint32(hashMemory) // #nosec G115 -- bounded by validateTuningFlags
		}
	case hash.IDPbkdf2Sha1, hash.IDPbkdf2Sha256, hash.IDPbkdf2Sha512:
		if hashIterations > 0 {
			p.Iterations = hashIterations
		}
	}
	return p
}

func printHashResult(algorithmID, encoded, format string) error {
	switch format {
	case "", "raw":
		fmt.Println(encoded)
		return nil
	case formatJSON:
		return printJSON(map[string]string{
			"algorithm": algorithmID,
			"hash":      encoded,
		})
	default:
		return fmt.Errorf("unknown --format %q (expected raw or json)", format)
	}
}

func init() {
	hashCmd.Flags().StringVarP(&hashAlgorithm, "algorithm", "a", "argon2id", fmt.Sprintf("hash algorithm (%v)", hashableAlgorithmIDs()))
	hashCmd.Flags().StringVar(&hashTarget, "target", "", fmt.Sprintf("platform preset, overrides --algorithm (%v)", target.Names()))
	hashCmd.Flags().IntVar(&hashCost, flagCost, 0, "bcrypt cost factor (4-31)")
	hashCmd.Flags().IntVar(&hashIterations, flagIterations, 0, "scrypt N as log2(N) / argon2 time cost / pbkdf2 iteration count")
	hashCmd.Flags().IntVar(&hashMemory, flagMemory, 0, "argon2 memory in KiB")
	hashCmd.Flags().IntVar(&hashParallel, flagParallelism, 0, "argon2 parallelism")
	hashCmd.Flags().IntVar(&hashSaltLength, flagSaltLength, 0, "salt length in bytes")
	hashCmd.Flags().IntVar(&hashKeyLength, flagKeyLength, 0, "derived key length in bytes")
	hashCmd.Flags().StringVar(&hashFormat, "format", "raw", "output format: raw | json")

	hashCmd.Flags().StringVar(&hashPasswordFlags.password, "password", "", "password to hash (warning: prefer --stdin or --password-file)")
	hashCmd.Flags().BoolVar(&hashPasswordFlags.stdin, "stdin", false, "read password from stdin")
	hashCmd.Flags().StringVar(&hashPasswordFlags.passwordFile, "password-file", "", "read password from file")
}

func hashableAlgorithmIDs() []string {
	var out []string
	for _, id := range hash.IDs() {
		algo, err := hash.Get(id)
		if err != nil || algo.LegacyOnly() {
			continue
		}
		out = append(out, id)
	}
	return out
}
