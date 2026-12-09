class MyError {
  static [Symbol.hasInstance](obj) {
    if (obj.error && obj.message && obj.code) {
      return true;
    }
  }
}

class MyError2 {
  constructor(error, message, code) {
    this.error = error;
    this.message = message;
    this.code = code;
  }
}

let err1 = {
  error: true,
  message: "Error 1",
  code: 1,
};

let err2 = {
  error: false,
};
console.log(err2 instanceof MyError2);
