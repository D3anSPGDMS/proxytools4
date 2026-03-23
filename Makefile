CC = gcc
CFLAGS = -fPIC -Wall -g -Wextra 
LDFLAGS = -ldl

TARGET = libproxy.so
SRC = src/proxy.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -shared -o $@ $^ $(LDFLAGS)

clean:
	rm -f $(TARGET)
