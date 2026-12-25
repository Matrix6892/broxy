"""Compare the FP32 graph with eager inference before allowing quantization."""
import numpy as np


class Parity:
    def __init__(self):
        self.pairs = []
        self.labels = 0
        self.maximum = 0.

    def check(self, actual, expected):
        if actual.shape != expected.shape or not (np.isfinite(actual).all() and np.isfinite(expected).all()):
            raise ValueError("nonfinite or mismatched output")
        self.maximum = max(self.maximum, float(np.max(np.abs(actual-expected))))
        # Rust max_by resolves ties in favour of the last label. Comparing all
        # labels on identical offsets also proves equality of decoded BIO spans.
        for step in (1, -1):
            np.testing.assert_array_equal(actual[..., ::step].argmax(-1),
                                          expected[..., ::step].argmax(-1))
        if actual.shape == (1, 2):
            self.pairs.append((actual.copy(), expected.copy()))
        elif actual.ndim == 3 and actual.shape[-1] == 11:
            self.labels += actual.shape[1]
        else:
            raise ValueError("unknown head")
        np.testing.assert_allclose(actual, expected, atol=1e-3, rtol=0.)

    def finish(self, threshold, margin, cutoff, samples):
        if len(self.pairs) != samples or self.labels < samples:
            raise ValueError("incomplete comparisons")
        def decisions(row):
            clean, positive = row[0]
            with np.errstate(over="ignore"):
                p = np.float32(1.) / (np.float32(1.) + np.exp(clean-positive))
            return (p > np.float32(threshold), abs(p-np.float32(threshold)) <= np.float32(margin),
                    p >= np.float32(cutoff))
        if any(decisions(x) != decisions(y) for x, y in self.pairs):
            raise ValueError("risk boundary changed")
        return dict(inputs=samples, bio_tokens=self.labels, risk_pairs=len(self.pairs),
                    atol=1e-3, rtol=0, maximum=self.maximum, discrepancies=0)
