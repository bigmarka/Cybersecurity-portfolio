CC     = gcc
CFLAGS = -Wall -Wextra -O2

.PHONY: all clean

all: ecdh_assign_2 rsa_assign_2

ecdh_assign_2: ecdh_assign_2.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o ecdh_assign_2 ecdh_assign_2.c -lsodium

rsa_assign_2: rsa_assign_2.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o rsa_assign_2 rsa_assign_2.c -lgmp -lsodium

clean:
	rm -f ecdh_assign_2 rsa_assign_2
