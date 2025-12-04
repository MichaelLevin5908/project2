CC=gcc
CPPFLAGS=-Wall -Wextra
LDFLAGS=
LDLIBS=-lcrypto

DEPS=io.o libsecurity.o security.o

all: server client gen_cert

server: server.o $(DEPS)
client: client.o $(DEPS)
gen_cert: gen_cert.o $(DEPS)

clean:
	@find . -type f \
		! -name "*.c" \
		! -name "*.h" \
		! -name "*.cpp" \
		! -name "*.hpp" \
		! -name "Makefile" \
		! -name "README.md" -delete
	@find . -type d \( ! -name "." \) -exec rm -rf {} +
