CC=gcc
CFLAGS=-Wall -g
LDLIBS += -lssl -lcrypto

# rclient is built only once rclient.c exists
all: server client $(if $(wildcard rclient.c),rclient)

server: server.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o server server.c $(LDLIBS)

client: client.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o client client.c $(LDLIBS)

rclient: rclient.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o rclient rclient.c $(LDLIBS)

clean:
	rm -f server client rclient *.o
