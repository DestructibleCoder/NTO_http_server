.PHONY: install clean run-proxy run-backend run-client

install:
	python3 -m pip install -r requirements.txt

run-proxy:
	python3 proxy.py

run-backend:
	python3 backend.py

run-client:
	python3 client.py

clean:
	rm -rf __pycache__
