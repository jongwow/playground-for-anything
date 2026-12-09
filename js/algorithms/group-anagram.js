var groupAnagrams = function (strs) {
  const maps = {};

  const A = "a".charCodeAt(0);
  const Z = "z".charCodeAt(0);

  for (let i = 0; i < strs.length; i += 1) {
    const str = strs[i].split("");

    const cnt = Array(Z - A + 1).fill(0);
    for (const c of str) cnt[c.charCodeAt(0) - A] += 1;

    const cntKey = cnt
      .map((v, i) => {
        if (v) return String.fromCharCode(i + A) + v;
        else v;
      })
      .filter((v) => v)
      .join("");

    console.log("cntKey", cntKey);
    if (maps[cntKey]) maps[cntKey].push(str.join(""));
    else maps[cntKey] = [str.join("")];
  }

  return Object.values(maps);
};

const a = groupAnagrams(["eat", "ate", "att"]);
console.log(a);
