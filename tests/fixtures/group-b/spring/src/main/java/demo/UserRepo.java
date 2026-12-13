package demo;

public class UserRepo {
    public List<User> find(String name) {
        return em.createNativeQuery("SELECT * FROM users WHERE name = '" + name + "'").getResultList();
    }
}
