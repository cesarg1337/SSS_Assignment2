# Assumptions
Assumptions are:
- Morefixes is cloned and in ../Morefixes.
- Docker is installed accordingly, see: https://docs.docker.com/engine/install/debian/
- The PostGreSQL database is setup. If not, it is very simple:
  run (from ../Morefixes):
  sudo systemctl start docker; cp env.sample .env; sudo docker compose up -d 
- The patches directory is in ../Morefixes-patches. It can be downloaded at: https://zenodo.org/records/20776007
- The Morefixes v4 dataset (.sql.gz) is in ../Morefixes. It can be downloaded at: https://zenodo.org/records/20776007

# Installation
We only need to install the interface for connecting Python to PostGreSQL.
Run:
python3 -m venv venv; source venv/bin/activate; python3 -m pip install -r requirements.txt
