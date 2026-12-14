"""Command-line self-test for the inspection pipeline."""

import argparse

from ai_shield.core.security_core import SecurityPipeline, self_test

__all__ = ["SecurityPipeline", "self_test"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    if parser.parse_args().self_test:
        self_test()
