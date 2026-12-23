#!/bin/sh
# Drive realistic user activity on the Flapjack Mac lab, for flapmon's
# activity tags and the Kafka/ClickHouse pipeline test. Every step is a real
# SSH login to login01 as one of the lab users (sshd, PAM and logind record
# a session), which runs a few commands and submits Slurm jobs.
#
#   deploy/lab/workload.sh [minutes]     (default: run until killed)
#
# Needs the lab up (flapjack: make lab-up) and FLAPJACK pointing at its
# binary (default ~/.t3/projects/flapjack/bin/flapjack).
FJ=${FLAPJACK:-$HOME/.t3/projects/flapjack/bin/flapjack}
USERS="alice bob carol dave"
END=$(( $(date +%s) + ${1:-525600} * 60 ))

as() { # as USER COMMAND: one login session
  "$FJ" lab ssh --vm login01 --user "$1" -- "$2" >/dev/null 2>&1
}

pick() { # pick WORD... : one at random
  shift $(( $(od -An -N2 -tu2 /dev/urandom) % $# )); echo "$1"
}

n=0
while [ "$(date +%s)" -lt "$END" ]; do
  n=$((n + 1))
  u=$(pick $USERS)
  case $(( n % 9 )) in
    0) as "$u" 'squeue; sbatch -N1 -J short --wrap "hostname; sleep 20"' ;;
    1) as "$u" 'sbatch -N2 -J pair --wrap "srun hostname; sleep 30"' ;;
    2) as "$u" 'sbatch -N1 -J fails --wrap "echo cannot open input.dat >&2; exit 3"' ;;
    3) as "$u" 'sbatch -N1 -J overrun -t 1 --wrap "sleep 150"' ;;
    4) as "$u" 'j=$(sbatch --parsable -N1 -J cancelled --wrap "sleep 300"); sleep 5; scancel $j' ;;
    5) as "$u" 'sbatch -N1 -J memhog --mem=100M --wrap "head -c 300M /dev/zero | tail > /dev/null"' ;;
    6) as "$u" 'srun -N1 -J interactive hostname; sinfo' ;;
    7) as "$u" 'id; uptime; echo wrong | sudo -S -k systemctl restart chronyd' ;;   # wrong password: a logged sudo failure
    8) as "$u" 'sbatch -N4 -J wide --wrap "srun -l hostname; sleep 15"' ;;
  esac
  sleep $(( 40 + $(od -An -N1 -tu1 /dev/urandom) % 40 ))
done
