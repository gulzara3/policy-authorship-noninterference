"""The run configuration is read when pani is first imported, so it is fixed here, before any test module loads."""
import os
import tempfile

os.environ["PANI_PROFILE"] = "quick"
os.environ["PANI_BACKEND"] = "none"
os.environ["PANI_OUT"] = tempfile.mkdtemp(prefix="pani_tests_")

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUN_OF_RECORD = os.path.join(REPO, "results", "run_of_record")
