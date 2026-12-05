"""Seed standard-library and NumPy RNGs when NumPy is installed."""
import random


def set_seed(seed: int) -> None:
    random.seed(seed)
    try:
        import numpy as np
    except ImportError:
        return
    np.random.seed(seed)
