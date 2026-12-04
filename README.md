# blast-converter

パスワード付きのページです。公開されているのは暗号化済みのデータだけで、パスワードを知っている人のブラウザの中でだけ開けます（PBKDF2-SHA256 60万回 → AES-256-GCM）。
読み込んだファイルはブラウザの中だけで処理し、どこにも送信しません。

## 更新のしかた

元のHTMLとパスワードはリポジトリに入れません（`src/` は .gitignore 済み）。

```
node tools/build.cjs decrypt '<パスワード>' src/app.html   # 公開中のページから元のHTMLを取り出す
# src/app.html を直す
node tools/build.cjs build src/app.html '<パスワード>'      # index.html を作り直す（同じパスワードのまま）
git add index.html && git commit -m "..." && git push
```

パスワードを変えるときは `build` に `--new` を付けます（端末に保存したログインは使えなくなり、全員もう一度入力が必要）。
