package scanner

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNewLicensesExpandsExpression(t *testing.T) {
	licenses := NewLicenses("(MIT OR Apache-2.0) AND GPL-3.0", "test")
	require.Len(t, licenses, 3)
	require.Equal(t, "MIT", licenses[0].SPDX)
	require.Equal(t, "Apache-2.0", licenses[1].SPDX)
	require.Equal(t, "GPL-3.0", licenses[2].SPDX)
}

func TestEvaluateLicenseExpressionPrecedence(t *testing.T) {
	rank, license, ok := EvaluateLicenseExpression("MIT OR GPL-3.0 AND AGPL-3.0", func(license string) int {
		switch license {
		case "AGPL-3.0":
			return 2
		case "GPL-3.0":
			return 1
		default:
			return 0
		}
	})
	require.True(t, ok)
	require.Zero(t, rank)
	require.Equal(t, "MIT", license)
}

func TestEvaluateLicenseExpressionWithException(t *testing.T) {
	rank, license, ok := EvaluateLicenseExpression("GPL-2.0-only WITH Classpath-exception-2.0", func(string) int { return 1 })
	require.True(t, ok)
	require.Equal(t, 1, rank)
	require.Equal(t, "GPL-2.0-only WITH Classpath-exception-2.0", license)
}
