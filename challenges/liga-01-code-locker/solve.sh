#!/usr/bin/env bash
# Проверка маршрута: нужен wine.
set -e
cd "$(dirname "$0")"
printf '%s\n' "$(cat route.txt)" | wine files/locker.exe | grep -o 'flag{[^}]*}'
