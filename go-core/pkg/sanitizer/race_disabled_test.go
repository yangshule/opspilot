//go:build !race

package sanitizer

import "time"

const sanitizerPerfBudget = 1 * time.Second
