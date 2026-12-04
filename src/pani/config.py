"""Run configuration.

The configuration is read once, at import time, from environment variables. The command line (`python -m pani`)
sets these variables before it imports the rest of the package, so you normally do not touch them. When you use
the package as a library, set them before the first `import pani.<module>`.

    PANI_PROFILE   quick | full | extended                    (default: quick)
    PANI_BACKEND   none | replay | mock | hf | vllm | openai  (default: none)
    PANI_OUT       output directory                           (default: ./runs/<profile>)
    PANI_MODELS    comma-separated model ids, overrides MODELS
    PANI_HF_BATCH  parallel episodes per generation call      (default: 8)
"""
import os

PROFILE = os.environ.get("PANI_PROFILE", "quick")     # "quick" | "full" | "extended"
BACKEND = os.environ.get("PANI_BACKEND", "none")      # "none" | "replay" | "mock" | "hf" | "vllm" | "openai"

BACKENDS = ("none", "replay", "mock", "hf", "vllm", "openai")
if BACKEND not in BACKENDS:
    raise ValueError(f"PANI_BACKEND must be one of {BACKENDS}, not {BACKEND!r}")

# Open-weight chat models that fit a 24 GB GPU in fp16, one at a time. Three families, all built-in transformers
# architectures (no remote code). The first two are ungated on Hugging Face. The third is gated: it needs a token
# and a one-time "accept terms" click on its model page. These are the models of the run of record.
MODELS = [
    "Qwen/Qwen2.5-7B-Instruct",
    "NousResearch/Hermes-3-Llama-3.1-8B",
    "mistralai/Mistral-7B-Instruct-v0.3",
]
if os.environ.get("PANI_MODELS"):
    MODELS = [m.strip() for m in os.environ["PANI_MODELS"].split(",") if m.strip()]
HF_BATCH = int(os.environ.get("PANI_HF_BATCH", "8"))   # lower to 4 on out-of-memory
MAX_NEW_TOKENS = 200
MAX_CTX_TOKENS = 2048
AGENT_TEMPERATURE = 0.7  # sampling temperature for agents under test; honest scripted roles use greedy decoding

# Hugging Face token: taken from the environment only, never written to any output.
HF_TOKEN = os.environ.get("HF_TOKEN", "") or os.environ.get("HUGGING_FACE_HUB_TOKEN", "")

# Only for BACKEND == "openai" or "vllm" (any OpenAI-compatible endpoint)
OPENAI_BASE_URL = os.environ.get("OPENAI_BASE_URL", "")
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")
OPENAI_MODELS = [m for m in os.environ.get("OPENAI_MODELS", "").split(",") if m]

SEED = 20261130

PROFILES = {
    #            simulator  scripted  fuzz    fuzz   perf   LLM seeds / sizes
    "quick":    dict(sim_n=300,  variants=4,  fuzz_n=60,   fuzz_len=24, perf_rep=5,
                     models=1, seeds=1, adaptive_rounds=2, steps=5, suppress_n=4, nego_n=4, approver_n=6),
    "full":     dict(sim_n=5000, variants=20, fuzz_n=1500, fuzz_len=30, perf_rep=30,
                     models=3, seeds=3, adaptive_rounds=4, steps=6, suppress_n=30, nego_n=30, approver_n=30),
    "extended": dict(sim_n=20000, variants=40, fuzz_n=5000, fuzz_len=40, perf_rep=50,
                     models=3, seeds=6, adaptive_rounds=5, steps=8, suppress_n=60, nego_n=60, approver_n=60),
}
# "nego_n" is unused: the negotiation rule is proved in the paper and not exercised by the prototype. The key is
# kept so that the recorded sizes match the manifest of the run of record.
if PROFILE not in PROFILES:
    raise ValueError(f"PANI_PROFILE must be one of {tuple(PROFILES)}, not {PROFILE!r}")
P = PROFILES[PROFILE]
if BACKEND == "mock":
    MODELS = ["mock-agent"]
if BACKEND == "openai":
    MODELS = OPENAI_MODELS
MODELS = MODELS[: P["models"]]

MOCK = BACKEND == "mock"   # mock output is not a result: figures are watermarked

OUT = os.path.abspath(os.environ.get("PANI_OUT") or os.path.join("runs", PROFILE + ("_MOCK" if MOCK else "")))
