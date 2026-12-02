export function insertIntoCreatedDocument(s: string) {
    const newDoc = document.implementation.createHTMLDocument("");
    newDoc.body.innerHTML = "<span>" + s + "</span>";                                                               
}
