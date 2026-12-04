package mcp

import "testing"

// TestCommandRowsNarrow (issue #22): on a 69 column terminal with a 42
// column prompt, `sudo -k; sudo true && echo ok2` takes two rows; the
// second row ("ok2") is part of the command, not output.
func TestCommandRowsNarrow(t *testing.T) {
	cmd := "sudo -k; sudo true && echo ok2"
	for _, tc := range []struct {
		col, cols, want int
	}{
		{42, 69, 2}, {2, 69, 1}, {39, 69, 1}, {40, 69, 2}, {0, 10, 3}, {5, 0, 1},
	} {
		if got := commandRows(tc.col, tc.cols, cmd); got != tc.want {
			t.Errorf("col %d of %d: %d rows, want %d", tc.col, tc.cols, got, tc.want)
		}
	}
	// The screen: prompt row 3 holds the command's first part and wraps
	// with a space in its last column, so the wrap flag is off; row 4
	// holds "ok2"; the output starts at row 5.
	wrapped := []bool{false, false, false, false, false, false, false}
	start := runStart{row: 3, rows: commandRows(42, 69, cmd)}
	if got := outputFrom(wrapped, len(wrapped), start); got != 5 {
		t.Errorf("output starts at row %d, want 5", got)
	}
	// Wrap flags that say more than the count win.
	wrapped[3], wrapped[4] = true, true
	if got := outputFrom(wrapped, len(wrapped), runStart{row: 3, rows: 1}); got != 6 {
		t.Errorf("with wrap flags: output starts at row %d, want 6", got)
	}
}
