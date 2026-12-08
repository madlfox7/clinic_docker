# Short names for scripts/stack.py; the logic lives there.
# Settings go through the environment, also from the command line:
#   make reset CONFIRM=yes   make start COMPOSE="docker compose -p planera"
#   COMPOSE, PYTHON, CONFIRM, RETIRE_FORCE, VERIFY_ARGS, TEST_*, PYTEST_ARGS
# Other commands: python3 scripts/stack.py (stop, fclean, logs, ps, test, tls-check, ngrok on|off)

PYTHON ?= python3

.PHONY: start restart clean reset audit-verify check-rls

start:
	$(PYTHON) scripts/stack.py start
restart:
	$(PYTHON) scripts/stack.py restart
clean:
	$(PYTHON) scripts/stack.py clean
reset:
	$(PYTHON) scripts/stack.py reset
audit-verify:
	$(PYTHON) scripts/stack.py audit-verify
check-rls:
	$(PYTHON) scripts/check_rls_order.py
