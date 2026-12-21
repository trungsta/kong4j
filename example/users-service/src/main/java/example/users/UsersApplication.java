package example.users;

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
 * The users application, reached through the gateway at /users.
 * It does no OAuth itself: the gateway authenticates the caller and names them in X-User-Name.
 */
@SpringBootApplication
@RestController
public class UsersApplication {
    record User(int id, String name, String email) {}

    private static final List<User> USERS = List.of(
        new User(1, "Ada Lovelace", "ada@example.com"),
        new User(2, "Alan Turing", "alan@example.com"));

    public static void main(String[] args) {
        SpringApplication.run(UsersApplication.class, args);
    }

    @GetMapping("/users")
    Map<String, Object> list(@RequestHeader(value = "X-User-Name", required = false) String user) {
        return Map.of("service", "users-service", "user", String.valueOf(user), "data", USERS);
    }

    @GetMapping("/users/{id}")
    ResponseEntity<User> one(@PathVariable int id) {
        return USERS.stream().filter(u -> u.id() == id).findFirst().map(ResponseEntity::ok).orElse(ResponseEntity.notFound().build());
    }
}
