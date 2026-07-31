"""The five AP2 roles, each as a plain Python object with no transport in it.

``ap2_demo.service`` wraps these in FastAPI apps; ``ap2_demo.transport`` lets a
scenario talk to either the in-process object or the HTTP service without
changing a line of the flow. Keeping the roles transport-free is what makes the
same code both a readable spec walkthrough and a real multi-service demo.
"""
