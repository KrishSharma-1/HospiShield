.PHONY: setup seed dev test lint demo docker-up docker-down clean

PYTHON ?= python
VENV_PY ?= backend/.venv/bin/python
ifeq ($(OS),Windows_NT)
	VENV_PY = backend/.venv/Scripts/python.exe
endif

setup:
	$(PYTHON) scripts/manage.py setup

seed:
	$(PYTHON) scripts/manage.py seed

dev:
	$(PYTHON) scripts/manage.py dev

test:
	$(PYTHON) scripts/manage.py test

lint:
	$(PYTHON) scripts/manage.py lint

demo:
	$(PYTHON) scripts/manage.py demo

docker-up:
	docker compose up --build

docker-down:
	docker compose down

clean:
	$(PYTHON) scripts/manage.py clean
