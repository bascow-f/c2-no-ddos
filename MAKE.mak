# NI YO SE COMO ESTA MIERDA SIRVE
CC = gcc
CFLAGS = -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
         -D_FORTIFY_SOURCE=3 -fstack-protector-strong \
         -fstack-clash-protection -fcf-protection=full \
         -fPIE -fPIC -march=x86-64 -mtune=generic \
         -Wformat -Wformat-security -Wnull-dereference \
         -Wstack-protector -fno-common -ftrapv

LDFLAGS = -pie -Wl,-z,now -Wl,-z,relro -Wl,-z,noexecstack \
          -Wl,-z,separate-code -Wl,--as-needed \
          -Wl,--no-allow-shlib-undefined -Wl,-Bsymbolic-functions

# Librerías
LIBS = -pthread -ldl -lm -lssl -lcrypto -lsodium -lsqlite3

# Targets
TARGET_SERVER = secure-service
TARGET_CLIENT = system-daemon
OBJ_SERVER = server_advanced.o crypto_secure.o db_encrypted.o auth_roles.o
OBJ_CLIENT = client_advanced.o sandbox.o key_rotation.o

.PHONY: all clean secure release debug analyze harden

all: secure

$(TARGET_SERVER): $(OBJ_SERVER)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS)
	@echo "[*] Hardening binary..."
	@strip --strip-all $@
	@readelf -l $@ | grep -q 'GNU_STACK.*RWE' || echo "[!] WARNING: Stack is executable!"

$(TARGET_CLIENT): $(OBJ_CLIENT)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) $(LIBS) -lseccomp
	@strip --strip-all $@

secure: $(TARGET_SERVER) $(TARGET_CLIENT)

release: CFLAGS += -O3 -flto -fwhole-program -fomit-frame-pointer
release: LDFLAGS += -flto
release: secure
	@echo "[*] Size optimization..."
	@size $(TARGET_SERVER) $(TARGET_CLIENT)

debug: CFLAGS += -DDEBUG -g -Og -fsanitize=address,undefined,leak
debug: LDFLAGS += -fsanitize=address,undefined,leak
debug: clean $(TARGET_SERVER)
	@echo "[*] Debug build with sanitizers"

analyze:
	@echo "[*] Running static analysis..."
	@scan-build --use-cc=$(CC) make clean all
	@cppcheck --enable=all --inconclusive --suppress=missingIncludeSystem .
	@flawfinder --quiet --minlevel=3 .

harden: $(TARGET_SERVER)
	@echo "[*] Security checks..."
	@checksec --file=$(TARGET_SERVER)
	@hardening-check $(TARGET_SERVER)
	@readelf -S $(TARGET_SERVER) | grep -E "(\.got|\.plt|\.got.plt)" || true

# Flags específicos por arquitectura
x86_64: CFLAGS += -m64 -msse4.2 -mpopcnt
arm: CC = arm-linux-gnueabi-gcc
arm: CFLAGS += -march=armv8-a+crypto -mtune=cortex-a72
mips: CC = mips-linux-gnu-gcc
mips: CFLAGS += -mips64r2 -mabi=64

clean:
	rm -f $(TARGET_SERVER) $(TARGET_CLIENT) *.o *.a

# Obfuscación sin UPX
obfuscate: release
	@echo "[*] Applying compile-time obfuscation..."
	@$(CC) $(CFLAGS) -o $(TARGET_SERVER)_obf -finline-functions \
		-fmerge-all-constants -fno-ident \
		-ffunction-sections -fdata-sections \
		-Wl,--gc-sections \
		server_advanced.c crypto_secure.c db_encrypted.c auth_roles.c \
		$(LDFLAGS) $(LIBS)
	@strip -s -R .comment -R .gnu.version $(TARGET_SERVER)_obf