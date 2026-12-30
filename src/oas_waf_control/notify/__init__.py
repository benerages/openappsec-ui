"""Messages to the admins about what cannot wait until somebody looks.

- prefs: what each user chose, what is set once for all, and where the secrets are kept
- targets: what may be entered as a target, and which addresses are never contacted
- send: one message to a web address or a mail server, with the standard library only
- outbox: the queue in the database, with its pauses and limits
- texts: the words, in English and German, and the JSON of a webhook
- watch: what happens on the server, and when it is worth a message
- service: puts them together for the app"""
