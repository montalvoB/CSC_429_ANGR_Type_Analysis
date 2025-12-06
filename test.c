#include <stdint.h>
#include <stdbool.h>

void calculate_pizza_order() {
	uint8_t num_pizzas = 2;
	uint32_t price_per_pizza = 1299; // cents
	char size = 'L';
	bool extra_cheese = true;
	bool delivery = false;
	int32_t discount = -300; // coupon
	uint8_t topping_count = 5;

	uint32_t total = price_per_pizza * num_pizzas;
	
	if (size == 'L') {
		total = total + 400;
	}

	total = total + (topping_count * 50); // 50 cent topping each
	
	if (extra_cheese) {
		total = total + 200;
	}

	if (delivery) {
		total = total + 500;
	}

	total = total + discount;
}

int main() {
	calculate_pizza_order();
	return 0;
}
