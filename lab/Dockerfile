# Sandbox image for analysis phases (cvehunt-toolbox).
# Build (needs network, ~5-10 min, once):
#   docker build -t cvehunt-toolbox lab/
# Usage: lab/sandbox.sh up <run> cvehunt-toolbox
FROM debian:bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential clang llvm clang-tidy cppcheck valgrind gdb \
      strace ltrace ripgrep jq file xxd \
      nodejs npm php-cli php-mbstring php-xml \
      golang-go default-jdk-headless maven \
      git curl python3 python3-pip unzip zip pkg-config \
      automake autoconf libtool make bsdextrautils \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install --break-system-packages semgrep pwntools ropper

# AFL++ built from source — newer than what apt ships.
RUN git clone --depth 1 https://github.com/AFLplusplus/AFLplusplus /tmp/AFL \
    && make -C /tmp/AFL all install \
    && rm -rf /tmp/AFL

WORKDIR /work
