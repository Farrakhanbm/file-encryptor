CXX      = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -O2 -Iinclude
LDFLAGS  = -lssl -lcrypto -lpthread

SRC = src/crypto.cpp src/threadpool.cpp src/encryptor.cpp src/main.cpp
OBJ = $(SRC:.cpp=.o)
BIN = file-encryptor

all: $(BIN)

$(BIN): $(OBJ)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJ) $(BIN)

.PHONY: all clean
