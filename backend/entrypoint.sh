#!/bin/bash
set -e

echo "Starting Xvfb..."

Xvfb :99 -screen 0 1920x1080x24 &
sleep 2

echo "Starting Fluxbox..."

fluxbox &
sleep 2

echo "Starting x11vnc..."

x11vnc -display :99 -forever -nopw -listen 0.0.0.0 &
sleep 2

echo "Starting noVNC..."

/opt/noVNC/utils/novnc_proxy \
  --vnc localhost:5900 \
  --listen 6080 &
sleep 2

echo "Starting backend..."

exec ./server