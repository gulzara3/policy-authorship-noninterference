"""Policy-Authorship Noninterference (PA-NI): reference simulator, prototype gateway and evaluation pipeline.

Library entry points
    pani.gateway.Env            the gateway and its world
    pani.defences.DEFENCES      the defences compared in the paper
    pani.policy.Refinement      the Z3 refinement checker
    pani.provenance.Prov        the provenance store with the authorship label query
    pani.simulator              the reference simulator of the abstract model
    pani.oracles                the silent-replay oracle and the checks of Definition 1

Command line
    python -m pani --help
"""

__version__ = "1.0.0"
