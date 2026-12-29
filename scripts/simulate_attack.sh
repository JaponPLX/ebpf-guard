#!/usr/bin/env bash
# Simula "servicio web comprometido que lanza una shell" dentro de un contenedor.
# Es inocuo: solo ejecuta `id`. Requiere Docker.
set -e
docker run --rm python:3-alpine python3 -c "import os; os.system('sh -c id')"
