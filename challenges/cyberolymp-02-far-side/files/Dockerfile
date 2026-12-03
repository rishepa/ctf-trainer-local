FROM pwn.red/jail

COPY --from=ubuntu@sha256:84e77dee7d1bc93fb029a45e3c6cb9d8aa4831ccfcc7103d36e876938d28895b / /srv

COPY flag.txt /srv/flag

WORKDIR /srv/app
COPY farside /srv/app/run

ENV JAIL_TIME=60
