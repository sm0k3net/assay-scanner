# Deliberately vulnerable LOCAL LAB ONLY: Alpine 3.16 (EOL).
# The password is supplied at build time and is never stored in source control.
# It exists to demonstrate read-only credentialed inventory, missing patches and EOL.
# Never expose port 2224 publicly.
FROM alpine:3.16
ARG SSH_LAB_PASSWORD
RUN test -n "$SSH_LAB_PASSWORD" \
 && apk add --no-cache openssh openssl \
 && echo "root:${SSH_LAB_PASSWORD}" | chpasswd \
 && ssh-keygen -A \
 && sed -i 's/#PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config \
 && sed -i 's/#PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
