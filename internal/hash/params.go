package hash

import (
	"fmt"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// WithDefaults returns p with every zero-valued field replaced by the
// matching field of defaults, so unset parameters fall back to an
// algorithm's or target's defaults.
func (p Params) WithDefaults(defaults Params) Params {
	if p.Cost == 0 {
		p.Cost = defaults.Cost
	}
	if p.N == 0 {
		p.N = defaults.N
	}
	if p.R == 0 {
		p.R = defaults.R
	}
	if p.P == 0 {
		p.P = defaults.P
	}
	if p.Memory == 0 {
		p.Memory = defaults.Memory
	}
	if p.Time == 0 {
		p.Time = defaults.Time
	}
	if p.Parallelism == 0 {
		p.Parallelism = defaults.Parallelism
	}
	if p.Iterations == 0 {
		p.Iterations = defaults.Iterations
	}
	if p.SaltLength == 0 {
		p.SaltLength = defaults.SaltLength
	}
	if p.KeyLength == 0 {
		p.KeyLength = defaults.KeyLength
	}
	return p
}

// Validate checks that p, once defaults have been filled in, holds
// parameters the given algorithm can safely use. Algorithms whose
// parameters are fixed by their format (md5-crypt, phpass, sha*-crypt) are
// not validated here.
func (p Params) Validate(algorithmID string) error {
	switch {
	case algorithmID == IDBcrypt:
		return validateBcryptCost(p.Cost)
	case algorithmID == IDScrypt:
		return validateScryptParams(p.N, p.R, p.P)
	case algorithmID == IDArgon2id || algorithmID == IDArgon2i:
		return validateArgon2Params(p)
	case strings.HasPrefix(algorithmID, pbkdf2Prefix):
		return ValidatePBKDF2Iterations(p.Iterations)
	}
	return nil
}

// validateBcryptCost rejects costs outside bcrypt's range; x/crypto would
// otherwise silently replace a cost below the minimum with its default.
func validateBcryptCost(cost int) error {
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		return fmt.Errorf("bcrypt cost must be between %d and %d, got %d", bcrypt.MinCost, bcrypt.MaxCost, cost)
	}
	return nil
}
