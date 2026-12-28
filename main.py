from parser import parser
from detector import analyze, report

log_files = {
    "ssh": "logs/OpenSSH_2k.log",
    "apache": "logs/Apache_2k.log",
    "linux": "logs/Linux_2k.log",
    "hdfs": "logs/HDFS_2k.log"
}

for log_type, filename in log_files.items():

    with open(filename, "r", encoding="utf-8") as file:

        for line in file:

            parsed_log = parser(log_type, line)

            if parsed_log:
                analyze(parsed_log)
                print(log_type, parsed_log)
            else:
                print(log_type, "Log ayrıştırılamadı")
               

report()