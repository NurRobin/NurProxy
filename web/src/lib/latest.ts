/**
 * Lets only the newest request through. Each call supersedes the ones before
 * it: their promises then never settle, neither with the answer nor with the
 * error, so code awaiting them simply stops and cannot overwrite what a newer
 * request already showed (a slow answer to an old filter, an old artifact's
 * history).
 */
export function latestOnly(): <T>(request: Promise<T>) => Promise<T> {
  let newest = 0;
  return <T>(request: Promise<T>) => {
    const mine = ++newest;
    return new Promise<T>((resolve, reject) => {
      request.then(
        (value) => { if (mine === newest) resolve(value); },
        (error) => { if (mine === newest) reject(error); },
      );
    });
  };
}
