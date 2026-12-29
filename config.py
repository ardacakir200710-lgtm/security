from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "data" / "logs"
DATA_DIR = BASE_DIR / "data"
MODEL_DIR = DATA_DIR / "models"
STATIC_DIR = BASE_DIR / "web" / "static"
TEMPLATE_DIR = BASE_DIR / "web" / "templates"
BANS_FILE = DATA_DIR / "bans.json"

LOG_FILES = {
    "OpenSSH": ("ssh", LOG_DIR / "OpenSSH_2k.log"),
    "Apache": ("apache", LOG_DIR / "Apache_2k.log"),
    "Linux": ("linux", LOG_DIR / "Linux_2k.log"),
    "HDFS": ("hdfs", LOG_DIR / "HDFS_2k.log"),
    "Windows": ("windows", LOG_DIR / "Windows_2k.log"),
}
