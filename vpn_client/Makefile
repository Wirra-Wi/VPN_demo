all:
	gcc client.c vpn_func.c -o client -lssl -lcrypto


test:
	sudo ip route del 192.168.2.0/24
	sudo ip route add 192.168.2.0/24 via 192.168.2.3

clean:
	rm client 
	