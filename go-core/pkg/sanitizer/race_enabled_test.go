//go:build race

package sanitizer

import "time"

// Race detector adds substantial CPU overhead (5x-20x) on regex-heavy workloads.
const sanitizerPerfBudget = 5 * time.Second
