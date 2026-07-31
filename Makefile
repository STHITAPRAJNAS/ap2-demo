.PHONY: install demo human-present human-not-present attacks serve test lint format clean

install:  ## Install the package and dev tooling
	pip install -e ".[dev]"

demo:  ## Run all three scenarios
	ap2-demo all

human-present:
	ap2-demo human-present

human-not-present:
	ap2-demo human-not-present

attacks:
	ap2-demo attacks

serve:  ## Run the four role services as separate processes
	ap2-demo serve

test:
	pytest -q

lint:
	ruff check src tests

format:
	ruff format src tests

clean:
	rm -rf .ap2-keys .pytest_cache .ruff_cache .logs
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
