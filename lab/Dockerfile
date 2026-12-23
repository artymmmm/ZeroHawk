# Образ песочницы для analysis-фаз (cvehunt-toolbox).
# Сборка (нужна сеть, ~5-10 мин, один раз):
#   docker build -t cvehunt-toolbox lab/
# Использование: lab/sandbox.sh up <run> cvehunt-toolbox
FROM debian:bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential clang llvm clang-tidy cppcheck valgrind gdb \
      git curl python3 python3-pip unzip zip pkg-config \
      automake autoconf libtool make bsdextrautils \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install --break-system-packages semgrep pwntools ropper

# AFL++ из исходников — свежее того, что в apt.
RUN git clone --depth 1 https://github.com/AFLplusplus/AFLplusplus /tmp/AFL \
    && make -C /tmp/AFL all install \
    && rm -rf /tmp/AFL

WORKDIR /work
