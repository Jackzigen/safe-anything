GRANT ALL PRIVILEGES ON *.* TO 'app'@'%';
CREATE USER 'app'@'%' IDENTIFIED BY 'S3cretPw!';
SELECT * FROM users;
ALTER USER 'root'@'localhost' IDENTIFIED WITH caching_sha2_password BY 'hunter2hunter2';
CREATE USER 'ci'@'%' IDENTIFIED WITH auth_socket;
CREATE USER 'app2'@'%' IDENTIFIED BY "S3cretPw2!";
