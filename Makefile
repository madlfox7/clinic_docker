PYTHON ?= python3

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
backup:
	$(PYTHON) scripts/stack.py backup
backup-verify:
	$(PYTHON) scripts/stack.py backup-verify
check-rls:
	$(PYTHON) scripts/check_rls_order.py
stop:
	$(PYTHON) scripts/stack.py stop
fclean:
	$(PYTHON) scripts/stack.py fclean
logs:
	$(PYTHON) scripts/stack.py logs
ps:
	$(PYTHON) scripts/stack.py ps
test:
	$(PYTHON) scripts/stack.py test
tls-check:
	$(PYTHON) scripts/stack.py tls-check
help:
	@$(PYTHON) scripts/stack.py help
	@echo "  check-rls      static check of RLS part order and SECURITY DEFINER (no Docker)"

.PHONY: start restart clean reset audit-verify backup backup-verify check-rls stop fclean logs ps test tls-check help
