package example.orders;

import java.util.List;
import java.util.Map;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

/**
 * The orders application, reached through the gateway at /orders.
 * It does no OAuth itself: the gateway authenticates the caller and names them in X-User-Name.
 */
@SpringBootApplication
@RestController
public class OrdersApplication {
    record Order(int id, int userId, String item, double total) {}

    private static final List<Order> ORDERS = List.of(
        new Order(1, 1, "keyboard", 129.00),
        new Order(2, 2, "monitor", 449.50),
        new Order(3, 1, "usb-c cable", 15.99));

    public static void main(String[] args) {
        SpringApplication.run(OrdersApplication.class, args);
    }

    @GetMapping("/orders")
    Map<String, Object> list(@RequestHeader(value = "X-User-Name", required = false) String user) {
        return Map.of("service", "orders-service", "user", String.valueOf(user), "data", ORDERS);
    }

    @GetMapping("/orders/{id}")
    ResponseEntity<Order> one(@PathVariable int id) {
        return ORDERS.stream().filter(o -> o.id() == id).findFirst().map(ResponseEntity::ok).orElse(ResponseEntity.notFound().build());
    }
}
